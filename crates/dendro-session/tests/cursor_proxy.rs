use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_ir::wire::{
    ColType, ColumnMeta, CursorPage, CursorStart, Output, OutputSink, PrepareMeta, SqlDialect,
    SqlValue, WireResult, WireSession,
};
use dendro_mywire::client::MyClientConfig;
use dendro_mywire::MyConfig;
use dendro_pgwire::client::PgClientConfig;
use dendro_pgwire::PgConfig;
use dendro_session::{BackendConfig, ConnectionPool, PoolConfig, ProxySession};

struct Sink {
    rows: Vec<i64>,
}
impl OutputSink for Sink {
    fn command(&mut self, _: &str, _: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _: &[ColumnMeta]) -> WireResult<()> {
        Ok(())
    }
    fn row(&mut self, row: &[SqlValue]) -> WireResult<()> {
        if let Some(SqlValue::Int32(v)) = row.first() {
            self.rows.push(*v as i64);
        }
        Ok(())
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
    }
}

struct CursorMock {
    exec_prepared_calls: Arc<AtomicUsize>,
    stream_calls: Arc<AtomicUsize>,
    open_calls: Arc<AtomicUsize>,
    fetch_calls: Arc<AtomicUsize>,
    close_calls: Arc<AtomicUsize>,
    active: Option<String>,
    next: i32,
}

impl CursorMock {
    fn rows() -> Vec<i32> {
        vec![1, 2, 3, 4, 5]
    }
}

impl WireSession for CursorMock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![Output::Command {
            tag: "OK".into(),
            affected: 0,
        }])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_prepared_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Output::Rows(dendro_ir::wire::RecordSet {
            columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
            rows: Self::rows()
                .into_iter()
                .map(|n| vec![SqlValue::Int32(n)])
                .collect(),
        }))
    }
    fn exec_prepared_stream(
        &mut self,
        _name: &str,
        _params: &[SqlValue],
        sink: &mut dyn OutputSink,
    ) -> WireResult<()> {
        self.stream_calls.fetch_add(1, Ordering::SeqCst);
        sink.begin_rows(&[ColumnMeta {
            name: "n".into(),
            ty: ColType::Int32,
        }])?;
        for n in Self::rows() {
            sink.row(&[SqlValue::Int32(n)])?;
        }
        sink.end_rows()
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn open_prepared_cursor(
        &mut self,
        cursor: &str,
        _name: &str,
        _params: &[SqlValue],
    ) -> WireResult<Option<CursorStart>> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        self.active = Some(cursor.to_string());
        self.next = 0;
        Ok(Some(CursorStart::Rows {
            columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
        }))
    }
    fn fetch_cursor(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn OutputSink,
    ) -> WireResult<CursorPage> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        if self.active.as_deref() != Some(cursor) {
            return Err(dendro_ir::wire::SqlError::new("26000", "no cursor"));
        }
        let rows = Self::rows();
        let mut emitted = 0usize;
        while emitted < max_rows && (self.next as usize) < rows.len() {
            sink.row(&[SqlValue::Int32(rows[self.next as usize])])?;
            self.next += 1;
            emitted += 1;
        }
        if (self.next as usize) >= rows.len() {
            self.active = None;
            Ok(CursorPage::Completed)
        } else {
            Ok(CursorPage::Suspended)
        }
    }
    fn close_cursor(&mut self, cursor: &str) -> WireResult<()> {
        self.close_calls.fetch_add(1, Ordering::SeqCst);
        if self.active.as_deref() == Some(cursor) {
            self.active = None;
        }
        Ok(())
    }
}

struct Counters {
    exec: Arc<AtomicUsize>,
    stream: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    fetch: Arc<AtomicUsize>,
    close: Arc<AtomicUsize>,
}

fn start_upstream(kind: SqlDialect) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>, Counters) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap().to_string();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = shutdown.clone();
    let c = Counters {
        exec: Arc::new(AtomicUsize::new(0)),
        stream: Arc::new(AtomicUsize::new(0)),
        open: Arc::new(AtomicUsize::new(0)),
        fetch: Arc::new(AtomicUsize::new(0)),
        close: Arc::new(AtomicUsize::new(0)),
    };
    let (e, s, o, f, cl) = (
        c.exec.clone(),
        c.stream.clone(),
        c.open.clone(),
        c.fetch.clone(),
        c.close.clone(),
    );
    let factory: Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync> = Arc::new(move || {
        Box::new(CursorMock {
            exec_prepared_calls: e.clone(),
            stream_calls: s.clone(),
            open_calls: o.clone(),
            fetch_calls: f.clone(),
            close_calls: cl.clone(),
            active: None,
            next: 0,
        })
    });
    let handle = match kind {
        SqlDialect::Pg => {
            let h = thread::spawn(move || {
                let _ = dendro_pgwire::serve_listener_with_shutdown(
                    listener,
                    PgConfig::trust(),
                    factory,
                    sh,
                );
            });
            h
        }
        SqlDialect::MySql => {
            let h = thread::spawn(move || {
                let _ = dendro_mywire::serve_listener_with_shutdown(
                    listener,
                    MyConfig::default(),
                    factory,
                    sh,
                );
            });
            h
        }
    };
    (addr, shutdown, handle, c)
}

#[test]
fn proxy_cursor_pages_pg_and_mysql_and_closes_cleanly() {
    for kind in [SqlDialect::Pg, SqlDialect::MySql] {
        let (addr, shutdown, handle, counters) = start_upstream(kind);
        let backend = match kind {
            SqlDialect::Pg => BackendConfig::Pg(PgClientConfig::new(addr, "alice")),
            SqlDialect::MySql => BackendConfig::MySql(MyClientConfig::new(addr, "root")),
        };
        let pool = Arc::new(ConnectionPool::new(backend, PoolConfig::default()));
        let mut proxy = ProxySession::new(pool.clone());
        proxy.set_dialect(kind);
        proxy.prepare("q", "SELECT n", &[]).unwrap();

        let start = proxy
            .open_prepared_cursor("p", "q", &[])
            .unwrap()
            .expect("cursor start");
        assert!(matches!(start, CursorStart::Rows { .. }));

        let mut sink = Sink { rows: Vec::new() };
        assert_eq!(proxy.fetch_cursor("p", 2, &mut sink).unwrap(), CursorPage::Suspended);
        assert_eq!(sink.rows, vec![1, 2]);
        assert_eq!(proxy.fetch_cursor("p", 2, &mut sink).unwrap(), CursorPage::Suspended);
        assert_eq!(sink.rows, vec![1, 2, 3, 4]);
        assert_eq!(proxy.fetch_cursor("p", 2, &mut sink).unwrap(), CursorPage::Completed);
        assert_eq!(sink.rows, vec![1, 2, 3, 4, 5]);

        // Early close must drain/close cursor and keep the connection usable.
        let _ = proxy.open_prepared_cursor("p2", "q", &[]).unwrap().unwrap();
        let mut sink2 = Sink { rows: Vec::new() };
        assert_eq!(proxy.fetch_cursor("p2", 1, &mut sink2).unwrap(), CursorPage::Suspended);
        proxy.close_cursor("p2").unwrap();
        let _ = proxy.prepare("q2", "SELECT n", &[]).unwrap();
        let _ = proxy.open_prepared_cursor("p3", "q2", &[]).unwrap().unwrap();
        let _ = proxy.fetch_cursor("p3", 5, &mut sink2).unwrap();

        assert_eq!(
            counters.exec.load(Ordering::SeqCst),
            0,
            "{kind:?}: exec_prepared should not be used for cursor streaming"
        );
        match kind {
            SqlDialect::Pg => {
                assert!(counters.open.load(Ordering::SeqCst) >= 1);
                assert!(counters.fetch.load(Ordering::SeqCst) >= 1);
            }
            SqlDialect::MySql => {
                assert!(counters.stream.load(Ordering::SeqCst) >= 1);
            }
        }

        drop(proxy);
        pool.close();
        shutdown.store(true, Ordering::Release);
        handle.join().expect("join");
    }
}
