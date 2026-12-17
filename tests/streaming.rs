//! Streaming / backpressure end-to-end tests through the proxy path.

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dendro_gateway::{start_with_shutdown, GatewayConfig};
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, OutputSink, PrepareMeta, SqlDialect, SqlError, SqlValue,
    WireResult, WireSession,
};
use dendro_mywire::client::MyClientConfig;
use dendro_mywire::MyConfig;
use dendro_pgwire::client::PgClientConfig;
use dendro_pgwire::PgConfig;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn gate() -> Arc<(Mutex<bool>, Condvar)> {
    Arc::new((Mutex::new(false), Condvar::new()))
}

fn release(g: &(Mutex<bool>, Condvar)) {
    let (lock, cv) = g;
    *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
    cv.notify_all();
}

/// Streaming session: emits row 0, waits for the external gate, then rows 1..N.
struct GatedStreamSession {
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl WireSession for GatedStreamSession {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(Vec::new())
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Command {
            tag: "OK".into(),
            affected: 0,
        })
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn exec_stream(&mut self, _sql: &str, sink: &mut dyn OutputSink) -> WireResult<usize> {
        let columns = vec![ColumnMeta {
            name: "v".into(),
            ty: ColType::Int32,
        }];
        sink.begin_rows(&columns)?;
        sink.row(&[SqlValue::Int32(1)])?;
        {
            let (lock, cv) = &*self.gate;
            let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !*released {
                released = cv.wait(released).unwrap_or_else(|p| p.into_inner());
            }
        }
        sink.row(&[SqlValue::Int32(2)])?;
        sink.row(&[SqlValue::Int32(3)])?;
        sink.end_rows()?;
        Ok(1)
    }
}

/// Burst session: produces many large rows, counting produced rows.
struct BurstSession {
    produced: Arc<AtomicUsize>,
}

impl WireSession for BurstSession {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(Vec::new())
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Command {
            tag: "OK".into(),
            affected: 0,
        })
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn exec_stream(&mut self, _sql: &str, sink: &mut dyn OutputSink) -> WireResult<usize> {
        let columns = vec![ColumnMeta {
            name: "blob".into(),
            ty: ColType::Utf8,
        }];
        sink.begin_rows(&columns)?;
        let payload = "x".repeat(64 * 1024);
        for i in 0..500 {
            sink.row(&[SqlValue::Utf8(format!("{i}:{payload}"))])?;
            self.produced.fetch_add(1, Ordering::SeqCst);
        }
        sink.end_rows()?;
        Ok(1)
    }
}

struct CollectSink {
    rows: Vec<i32>,
    first_tx: Option<mpsc::Sender<()>>,
}

impl OutputSink for CollectSink {
    fn command(&mut self, _tag: &str, _affected: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _columns: &[ColumnMeta]) -> WireResult<()> {
        Ok(())
    }
    fn row(&mut self, row: &[SqlValue]) -> WireResult<()> {
        if let Some(SqlValue::Int32(v)) = row.first() {
            self.rows.push(*v);
        } else {
            self.rows.push(-1);
        }
        if self.rows.len() == 1 {
            if let Some(tx) = self.first_tx.take() {
                let _ = tx.send(());
            }
        }
        Ok(())
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
    }
}

struct BlockingSink {
    received: Arc<AtomicUsize>,
    first_tx: Option<mpsc::Sender<()>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl OutputSink for BlockingSink {
    fn command(&mut self, _tag: &str, _affected: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _columns: &[ColumnMeta]) -> WireResult<()> {
        Ok(())
    }
    fn row(&mut self, _row: &[SqlValue]) -> WireResult<()> {
        self.received.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.first_tx.take() {
            let _ = tx.send(());
            let (lock, cv) = &*self.gate;
            let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !*released {
                released = cv.wait(released).unwrap_or_else(|p| p.into_inner());
            }
        }
        Ok(())
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
    }
}

#[test]
fn pg_proxy_streams_rows_before_completion() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let gate = gate();
    let factory_gate = gate.clone();
    let factory: dendro_pgwire::SessionFactory = Arc::new(move || {
        Box::new(GatedStreamSession {
            gate: factory_gate.clone(),
        }) as Box<dyn WireSession>
    });
    let upstream_thread = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            upstream_listener,
            PgConfig::trust(),
            factory,
            up_sh,
        )
    });

    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: free_port(),
        mysql_port: 0,
        pg_backend: Some(PgClientConfig::new(upstream_addr.to_string(), "alice")),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().0.expect("pg listener");

    let (first_tx, first_rx) = mpsc::channel();
    let client_cfg = PgClientConfig::new(frontend_addr.to_string(), "alice");
    let client_thread = thread::spawn(move || -> WireResult<Vec<i32>> {
        let mut client = dendro_pgwire::client::PgClient::connect(client_cfg)?;
        let mut sink = CollectSink {
            rows: Vec::new(),
            first_tx: Some(first_tx),
        };
        client.exec_stream("SELECT stream", &mut sink)?;
        client.close();
        Ok(sink.rows)
    });

    // The first row must arrive while the upstream is still blocked after row 0.
    match first_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(()) => {}
        Err(_) => {
            release(&gate);
            let _ = client_thread.join();
            running.request_shutdown();
            let _ = running.wait();
            upstream_shutdown.store(true, Ordering::Release);
            let _ = upstream_thread.join();
            panic!("first streamed row did not arrive before query completion");
        }
    }
    release(&gate);
    let rows = client_thread.join().expect("client thread").expect("stream result");
    assert_eq!(rows, vec![1, 2, 3]);

    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, Ordering::Release);
    upstream_thread.join().expect("join").expect("upstream shutdown");
}

#[test]
fn mysql_proxy_streams_rows_before_completion() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let gate = gate();
    let factory_gate = gate.clone();
    let factory: dendro_mywire::SessionFactory = Arc::new(move || {
        Box::new(GatedStreamSession {
            gate: factory_gate.clone(),
        }) as Box<dyn WireSession>
    });
    let upstream_thread = thread::spawn(move || {
        dendro_mywire::serve_listener_with_shutdown(
            upstream_listener,
            MyConfig::default(),
            factory,
            up_sh,
        )
    });

    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: 0,
        mysql_port: free_port(),
        mysql_backend: Some(MyClientConfig::new(upstream_addr.to_string(), "root")),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().1.expect("mysql listener");

    let (first_tx, first_rx) = mpsc::channel();
    let client_cfg = MyClientConfig::new(frontend_addr.to_string(), "root");
    let client_thread = thread::spawn(move || -> WireResult<Vec<i32>> {
        let mut client = dendro_mywire::client::MyClient::connect(client_cfg)?;
        let mut sink = CollectSink {
            rows: Vec::new(),
            first_tx: Some(first_tx),
        };
        client.exec_stream("SELECT stream", &mut sink)?;
        client.close();
        Ok(sink.rows)
    });

    match first_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(()) => {}
        Err(_) => {
            release(&gate);
            let _ = client_thread.join();
            running.request_shutdown();
            let _ = running.wait();
            upstream_shutdown.store(true, Ordering::Release);
            let _ = upstream_thread.join();
            panic!("first streamed row did not arrive before query completion");
        }
    }
    release(&gate);
    let rows = client_thread.join().expect("client thread").expect("stream result");
    assert_eq!(rows, vec![1, 2, 3]);

    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, Ordering::Release);
    upstream_thread.join().expect("join").expect("upstream shutdown");
}

#[test]
fn pg_proxy_applies_backpressure_with_bounded_prefetch() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let produced = Arc::new(AtomicUsize::new(0));
    let factory_produced = produced.clone();
    let factory: dendro_pgwire::SessionFactory = Arc::new(move || {
        Box::new(BurstSession {
            produced: factory_produced.clone(),
        }) as Box<dyn WireSession>
    });
    let upstream_thread = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            upstream_listener,
            PgConfig::trust(),
            factory,
            up_sh,
        )
    });

    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: free_port(),
        mysql_port: 0,
        pg_backend: Some(PgClientConfig::new(upstream_addr.to_string(), "alice")),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().0.expect("pg listener");

    let (first_tx, first_rx) = mpsc::channel();
    let sink_gate = gate();
    let sink_gate_thread = sink_gate.clone();
    let received = Arc::new(AtomicUsize::new(0));
    let received_thread = received.clone();
    let client_cfg = PgClientConfig::new(frontend_addr.to_string(), "alice");
    let client_thread = thread::spawn(move || -> WireResult<()> {
        let mut client = dendro_pgwire::client::PgClient::connect(client_cfg)?;
        let mut sink = BlockingSink {
            received: received_thread,
            first_tx: Some(first_tx),
            gate: sink_gate_thread,
        };
        client.exec_stream("SELECT burst", &mut sink)?;
        client.close();
        Ok(())
    });

    // Wait for the client to block in row(0); then verify upstream prefetch
    // is bounded well below the full 500-row result.
    first_rx.recv_timeout(Duration::from_secs(5)).expect("first row");
    thread::sleep(Duration::from_millis(150));
    let produced_while_blocked = produced.load(Ordering::SeqCst);
    assert!(
        produced_while_blocked < 500,
        "backpressure failed: upstream produced {produced_while_blocked}/500 rows while downstream blocked"
    );
    assert!(
        produced_while_blocked > 0,
        "upstream produced no rows before blocking"
    );
    let started = Instant::now();
    release(&sink_gate);
    client_thread.join().expect("client thread").expect("stream result");
    assert_eq!(received.load(Ordering::SeqCst), 500);
    assert!(started.elapsed() < Duration::from_secs(10));

    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, Ordering::Release);
    upstream_thread.join().expect("join").expect("upstream shutdown");
}

#[allow(dead_code)]
fn _dialect(_d: SqlDialect, _e: SqlError) {}
