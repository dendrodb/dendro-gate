//! Execute(max_rows) / PortalSuspended wire contract tests.
//!
//! 覆盖 `dendro-ir/spec/wire.allium` 的 open question：
//! "Should Execute(max_rows) emit PortalSuspended and stream DataRow?"
//! 本实现选择 wire 级挂起：首次 Execute 全量执行并缓存，后续 Execute 续发。

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

use dendro_pgwire::PgConfig;

const PROTOCOL_3: i32 = 196608;

fn startup_frame(user: &str, database: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(PROTOCOL_3.to_be_bytes());
    for (key, value) in [("user", user), ("database", database)] {
        payload.extend(key.as_bytes());
        payload.push(0);
        payload.extend(value.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let mut frame = ((payload.len() + 4) as i32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame
}

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend(((payload.len() + 4) as i32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn parse_frame(name: &str, sql: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(name.as_bytes());
    p.push(0);
    p.extend(sql.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes());
    fe(b'P', p)
}

fn bind_frame(portal: &str, stmt: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(stmt.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes()); // param format count
    p.extend(0i16.to_be_bytes()); // param count
    p.extend(0i16.to_be_bytes()); // result format count
    fe(b'B', p)
}

fn execute_frame(portal: &str, max_rows: i32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(max_rows.to_be_bytes());
    fe(b'E', p)
}

fn sync_frame() -> Vec<u8> {
    fe(b'S', vec![])
}

fn terminate_frame() -> Vec<u8> {
    fe(b'X', vec![])
}

fn read_frame(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    client.read_exact(&mut head).expect("header");
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    client.read_exact(&mut payload).expect("payload");
    (head[0], payload)
}

fn read_until_ready(client: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let (tag, payload) = read_frame(client);
        msgs.push((tag, payload));
        if tag == b'Z' {
            return msgs;
        }
    }
}

fn read_tags_until_ready(client: &mut TcpStream) -> Vec<u8> {
    read_until_ready(client)
        .into_iter()
        .map(|(tag, _)| tag)
        .collect()
}

/// 单列表 DataRow 的文本值（测试 mock 只回 Int32 单列）
fn data_row_value(payload: &[u8]) -> String {
    let ncols = i16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(ncols, 1, "mock returns exactly one column");
    let len = i32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    assert!(len >= 0, "mock never returns NULL");
    let bytes = &payload[6..6 + len as usize];
    String::from_utf8(bytes.to_vec()).expect("text cell is utf8")
}

enum Reply {
    Rows(Vec<i32>),
    Command(&'static str),
}

struct Mock {
    reply: Reply,
    exec_prepared_calls: Arc<AtomicUsize>,
}

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_prepared_calls.fetch_add(1, Ordering::SeqCst);
        match &self.reply {
            Reply::Rows(vals) => Ok(Output::Rows(RecordSet {
                columns: vec![ColumnMeta {
                    name: "x".into(),
                    ty: ColType::Int32,
                }],
                rows: vals.iter().map(|v| vec![SqlValue::Int32(*v)]).collect(),
            })),
            Reply::Command(tag) => Ok(Output::Command {
                tag: (*tag).into(),
                affected: 1,
            }),
        }
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn txn_status(&self) -> u8 {
        b'I'
    }
}

fn start_session(reply: Reply) -> (TcpStream, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let exec_prepared_calls = Arc::new(AtomicUsize::new(0));
    let mock = Mock {
        reply,
        exec_prepared_calls: exec_prepared_calls.clone(),
    };
    let worker = thread::spawn(move || {
        let _ = dendro_pgwire::handle_connection(server, Box::new(mock), PgConfig::trust());
    });
    client
        .write_all(&startup_frame("alice", "app"))
        .expect("startup");
    read_tags_until_ready(&mut client);
    (client, exec_prepared_calls, worker)
}

/// Parse/Bind 一次并等 Sync，建立名为 "p" 的 portal。
fn prepare_bind(client: &mut TcpStream) {
    client
        .write_all(&parse_frame("s", "select x from t"))
        .expect("parse");
    client.write_all(&bind_frame("p", "s")).expect("bind");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(client);
    assert!(tags.contains(&b'1'), "ParseComplete: {tags:?}");
    assert!(tags.contains(&b'2'), "BindComplete: {tags:?}");
}

fn finish(client: &mut TcpStream, worker: thread::JoinHandle<()>) {
    let _ = client.write_all(&terminate_frame());
    worker.join().expect("worker");
}

#[test]
fn execute_max_rows_streams_with_portal_suspended() {
    let (mut client, exec_prepared_calls, worker) = start_session(Reply::Rows(vec![1, 2, 3, 4, 5]));
    prepare_bind(&mut client);

    client.write_all(&execute_frame("p", 2)).expect("execute 1");
    client.write_all(&execute_frame("p", 2)).expect("execute 2");
    client.write_all(&execute_frame("p", 2)).expect("execute 3");
    client.write_all(&sync_frame()).expect("sync");

    let msgs = read_until_ready(&mut client);
    let tags: Vec<u8> = msgs.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags,
        vec![b'D', b'D', b's', b'D', b'D', b's', b'D', b'C', b'Z'],
        "2 rows + 's', 2 rows + 's', 1 row + CommandComplete"
    );
    let values: Vec<String> = msgs
        .iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(_, payload)| data_row_value(payload))
        .collect();
    assert_eq!(
        values,
        vec![
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
            "5".to_string()
        ],
        "resume must not duplicate or drop rows"
    );
    assert_eq!(
        exec_prepared_calls.load(Ordering::SeqCst),
        1,
        "exec_prepared only on first Execute"
    );
    finish(&mut client, worker);
}

#[test]
fn execute_max_rows_zero_sends_all_remaining_rows() {
    let (mut client, exec_prepared_calls, worker) = start_session(Reply::Rows(vec![1, 2, 3, 4, 5]));
    prepare_bind(&mut client);

    client.write_all(&execute_frame("p", 0)).expect("execute");
    client.write_all(&sync_frame()).expect("sync");

    let msgs = read_until_ready(&mut client);
    let tags: Vec<u8> = msgs.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags,
        vec![b'D', b'D', b'D', b'D', b'D', b'C', b'Z'],
        "max_rows=0 streams every row then CommandComplete, no suspension"
    );
    let values: Vec<String> = msgs
        .iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(_, payload)| data_row_value(payload))
        .collect();
    assert_eq!(
        values,
        vec!["1", "2", "3", "4", "5"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
    );
    assert_eq!(exec_prepared_calls.load(Ordering::SeqCst), 1);
    finish(&mut client, worker);
}

#[test]
fn execute_zero_after_suspension_drains_remaining_rows() {
    let (mut client, exec_prepared_calls, worker) = start_session(Reply::Rows(vec![1, 2, 3, 4, 5]));
    prepare_bind(&mut client);

    client.write_all(&execute_frame("p", 2)).expect("execute 1");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(&mut client);
    assert_eq!(tags, vec![b'D', b'D', b's', b'Z']);

    client.write_all(&execute_frame("p", 0)).expect("execute 2");
    client.write_all(&sync_frame()).expect("sync");
    let msgs = read_until_ready(&mut client);
    let tags: Vec<u8> = msgs.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags,
        vec![b'D', b'D', b'D', b'C', b'Z'],
        "max_rows=0 drains only the remaining 3 rows"
    );
    let values: Vec<String> = msgs
        .iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(_, payload)| data_row_value(payload))
        .collect();
    assert_eq!(
        values,
        vec!["3", "4", "5"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        exec_prepared_calls.load(Ordering::SeqCst),
        1,
        "resume must not re-execute"
    );
    finish(&mut client, worker);
}

#[test]
fn execute_command_output_never_suspends() {
    let (mut client, exec_prepared_calls, worker) = start_session(Reply::Command("INSERT 0 1"));
    prepare_bind(&mut client);

    client.write_all(&execute_frame("p", 2)).expect("execute");
    client.write_all(&sync_frame()).expect("sync");

    let tags = read_tags_until_ready(&mut client);
    assert_eq!(
        tags,
        vec![b'C', b'Z'],
        "Output::Command sends CommandComplete immediately, no PortalSuspended"
    );
    assert_eq!(exec_prepared_calls.load(Ordering::SeqCst), 1);
    finish(&mut client, worker);
}

struct CursorMock {
    exec_calls: Arc<AtomicUsize>,
    open_calls: Arc<AtomicUsize>,
    fetch_calls: Arc<AtomicUsize>,
    close_calls: Arc<AtomicUsize>,
    active: Option<String>,
    next: usize,
}

impl WireSession for CursorMock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
            rows: (1..=5).map(|n| vec![SqlValue::Int32(n)]).collect(),
        }))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn open_prepared_cursor(
        &mut self,
        cursor: &str,
        _name: &str,
        _params: &[SqlValue],
    ) -> WireResult<Option<dendro_ir::wire::CursorStart>> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        self.active = Some(cursor.to_string());
        self.next = 0;
        Ok(Some(dendro_ir::wire::CursorStart::Rows {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
        }))
    }
    fn fetch_cursor(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn dendro_ir::wire::OutputSink,
    ) -> WireResult<dendro_ir::wire::CursorPage> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        if self.active.as_deref() != Some(cursor) {
            return Err(dendro_ir::wire::SqlError::new("26000", "no cursor"));
        }
        let mut emitted = 0usize;
        while emitted < max_rows && self.next < 5 {
            sink.row(&[SqlValue::Int32((self.next + 1) as i32)])?;
            self.next += 1;
            emitted += 1;
        }
        if self.next >= 5 {
            self.active = None;
            Ok(dendro_ir::wire::CursorPage::Completed)
        } else {
            Ok(dendro_ir::wire::CursorPage::Suspended)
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

#[test]
fn execute_max_rows_streams_through_session_cursor_without_cache() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let open_calls = Arc::new(AtomicUsize::new(0));
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let close_calls = Arc::new(AtomicUsize::new(0));
    let mock = CursorMock {
        exec_calls: exec_calls.clone(),
        open_calls: open_calls.clone(),
        fetch_calls: fetch_calls.clone(),
        close_calls: close_calls.clone(),
        active: None,
        next: 0,
    };
    let worker = thread::spawn(move || {
        let _ = dendro_pgwire::handle_connection(server, Box::new(mock), PgConfig::trust());
    });
    client
        .write_all(&startup_frame("alice", "app"))
        .expect("startup");
    read_tags_until_ready(&mut client);
    prepare_bind(&mut client);

    client.write_all(&execute_frame("p", 2)).expect("execute 1");
    client.write_all(&execute_frame("p", 2)).expect("execute 2");
    client.write_all(&execute_frame("p", 2)).expect("execute 3");
    client.write_all(&sync_frame()).expect("sync");
    let msgs = read_until_ready(&mut client);
    let tags: Vec<u8> = msgs.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags,
        vec![b'D', b'D', b's', b'D', b'D', b's', b'D', b'C', b'Z']
    );
    let values: Vec<String> = msgs
        .iter()
        .filter(|(tag, _)| *tag == b'D')
        .map(|(_, payload)| data_row_value(payload))
        .collect();
    assert_eq!(values, vec!["1", "2", "3", "4", "5"]);
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0, "cursor path must not call exec_prepared");
    assert_eq!(open_calls.load(Ordering::SeqCst), 1);
    assert!(fetch_calls.load(Ordering::SeqCst) >= 3);

    // Close an active portal invokes close_cursor.
    prepare_bind(&mut client);
    client.write_all(&execute_frame("p", 1)).expect("execute partial");
    client.write_all(&sync_frame()).expect("sync");
    let partial = read_tags_until_ready(&mut client);
    assert!(partial.contains(&b's'));
    let mut close_payload = vec![b'P'];
    close_payload.extend_from_slice(b"p\0");
    client.write_all(&fe(b'C', close_payload)).expect("close portal");
    client.write_all(&sync_frame()).expect("sync");
    let _ = read_tags_until_ready(&mut client);
    assert!(close_calls.load(Ordering::SeqCst) >= 1);
    finish(&mut client, worker);
}
