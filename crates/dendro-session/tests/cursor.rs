use dendro_ir::wire::{
    ColType, ColumnMeta, CursorPage, CursorStart, OutputSink, SqlValue, WireResult, WireSession,
};
use dendro_session::MemorySession;

struct Collect {
    rows: Vec<Vec<SqlValue>>,
}

impl OutputSink for Collect {
    fn command(&mut self, _tag: &str, _affected: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _columns: &[ColumnMeta]) -> WireResult<()> {
        Ok(())
    }
    fn row(&mut self, row: &[SqlValue]) -> WireResult<()> {
        self.rows.push(row.to_vec());
        Ok(())
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
    }
}

#[test]
fn memory_session_cursor_pages_prepared_result() {
    let mut sess = MemorySession::memory();
    sess.exec("CREATE TABLE t (id INT PRIMARY KEY)").unwrap();
    sess.exec("INSERT INTO t VALUES (1), (2), (3), (4), (5)")
        .unwrap();
    sess.prepare("q", "SELECT id FROM t ORDER BY id", &[ColType::Int32])
        .unwrap();
    let start = sess.open_prepared_cursor("p", "q", &[]).unwrap().unwrap();
    match start {
        CursorStart::Rows { columns } => assert_eq!(columns.len(), 1),
        other => panic!("expected rows, got {other:?}"),
    }
    let mut sink = Collect { rows: Vec::new() };
    assert_eq!(
        sess.fetch_cursor("p", 2, &mut sink).unwrap(),
        CursorPage::Suspended
    );
    assert_eq!(sink.rows.len(), 2);
    assert_eq!(sink.rows[0], vec![SqlValue::Int32(1)]);
    assert_eq!(
        sess.fetch_cursor("p", 2, &mut sink).unwrap(),
        CursorPage::Suspended
    );
    assert_eq!(sink.rows.len(), 4);
    assert_eq!(
        sess.fetch_cursor("p", 2, &mut sink).unwrap(),
        CursorPage::Completed
    );
    assert_eq!(sink.rows.len(), 5);
    assert_eq!(sink.rows[4], vec![SqlValue::Int32(5)]);
    assert!(sess.fetch_cursor("p", 2, &mut sink).is_err());
}

#[test]
fn memory_session_cursor_early_close_and_command_start() {
    let mut sess = MemorySession::memory();
    sess.exec("CREATE TABLE t (id INT)").unwrap();
    sess.exec("INSERT INTO t VALUES (1), (2), (3)").unwrap();
    sess.prepare("q", "SELECT id FROM t", &[ColType::Int32])
        .unwrap();
    sess.open_prepared_cursor("p", "q", &[]).unwrap().unwrap();
    let mut sink = Collect { rows: Vec::new() };
    assert_eq!(
        sess.fetch_cursor("p", 1, &mut sink).unwrap(),
        CursorPage::Suspended
    );
    sess.close_cursor("p").unwrap();
    assert!(sess.fetch_cursor("p", 1, &mut sink).is_err());

    // Command statement returns CursorStart::Command without opening a cursor.
    sess.prepare("ins", "INSERT INTO t VALUES (9)", &[]).unwrap();
    match sess.open_prepared_cursor("p2", "ins", &[]).unwrap().unwrap() {
        CursorStart::Command { affected, .. } => assert_eq!(affected, 1),
        other => panic!("expected command, got {other:?}"),
    }
}
