//! Reference embedded session engine for the wire gateway.
//!
//! Statement parsing and normalization stay in `dendro-parse`
//! (`statement::parse_statements`).  This module owns only catalog storage and
//! execution: an in-memory table store, basic SQL expressions, DDL/DML, query
//! evaluation, per-session transactions and prepared statements.  Unsupported
//! forms fail explicitly; there is no silent drop.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use dendro_parse::statement::{
    parse_statements, BinOp, CreateTable, Delete, Expr, Insert, JoinKind, OrderItem,
    Query, Script, SelectItem, Stmt, TableRef, UnaryOp, Update, ValueType, WireDialect,
};
use dendro_sql::wire::{
    days_from_civil, to_text, ColType, ColumnMeta, Output, PrepareMeta,
    RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_sql::{SqlDialect, SqlError};

// ---------------------------------------------------------------------------
// Public database / session handles
// ---------------------------------------------------------------------------

type Catalog = BTreeMap<String, Table>;

/// Shared in-memory database handle used to create per-connection sessions.
#[derive(Clone, Default)]
pub struct MemoryDatabase {
    catalog: Arc<Mutex<Catalog>>,
}

impl MemoryDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn connect(&self) -> GatewaySession {
        GatewaySession {
            catalog: self.catalog.clone(),
            dialect: SqlDialect::Pg,
            user: "dendro".to_string(),
            cancel: Arc::new(AtomicBool::new(false)),
            prepared: HashMap::new(),
            txn: None,
            txn_failed: false,
            vars: BTreeMap::new(),
        }
    }

    /// Session factory for `dendro-pgwire` / `dendro-mywire`.
    pub fn factory(&self) -> Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync> {
        let db = self.clone();
        Arc::new(move || Box::new(db.connect()) as Box<dyn WireSession>)
    }

    pub fn table_names(&self) -> Vec<String> {
        let guard = lock_catalog(&self.catalog);
        guard.values().map(|table| table.name.clone()).collect()
    }
}

fn lock_catalog(catalog: &Mutex<Catalog>) -> std::sync::MutexGuard<'_, Catalog> {
    catalog.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Catalog types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Column {
    name: String,
    ty: ColType,
    nullable: bool,
    default: Option<SqlValue>,
    auto_increment: bool,
}

#[derive(Clone, Debug)]
struct Table {
    name: String,
    columns: Vec<Column>,
    rows: Vec<Vec<SqlValue>>,
    primary_key: Vec<usize>,
    unique_keys: Vec<Vec<usize>>,
    next_auto: i64,
}

impl Table {
    fn column_index(&self, name: &str) -> WireResult<usize> {
        self.columns
            .iter()
            .position(|column| column.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                SqlError::undefined_column(format!(
                    "column \"{name}\" does not exist in table \"{}\"",
                    self.name
                ))
            })
    }

    fn schema(&self, qualifier: Option<&str>) -> Vec<ColBinding> {
        let table = qualifier
            .unwrap_or(&self.name)
            .to_ascii_lowercase();
        self.columns
            .iter()
            .map(|column| ColBinding {
                table: Some(table.clone()),
                name: column.name.clone(),
                ty: column.ty,
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct ColBinding {
    table: Option<String>,
    name: String,
    ty: ColType,
}

#[derive(Clone, Debug)]
struct Relation {
    schema: Vec<ColBinding>,
    rows: Vec<Vec<SqlValue>>,
}

#[derive(Clone, Debug)]
struct Prepared {
    script: Script,
    meta: PrepareMeta,
}

/// One connection's wire session (`WireSession` implementation).
pub struct GatewaySession {
    catalog: Arc<Mutex<Catalog>>,
    dialect: SqlDialect,
    user: String,
    cancel: Arc<AtomicBool>,
    prepared: HashMap<String, Prepared>,
    txn: Option<Catalog>,
    txn_failed: bool,
    vars: BTreeMap<String, String>,
}

impl GatewaySession {
    pub fn memory() -> Self {
        MemoryDatabase::new().connect()
    }

    fn wire_dialect(&self) -> WireDialect {
        match self.dialect {
            SqlDialect::Pg => WireDialect::Pg,
            SqlDialect::MySql => WireDialect::MySql,
        }
    }

    fn check_cancel(&self) -> WireResult<()> {
        if self.cancel.load(AtomicOrdering::Acquire) {
            return Err(SqlError::new(
                "57014",
                "canceling statement due to user request",
            ));
        }
        Ok(())
    }

    fn with_catalog<R>(&mut self, f: impl FnOnce(&mut Catalog) -> WireResult<R>) -> WireResult<R> {
        if let Some(txn) = &mut self.txn {
            f(txn)
        } else {
            let mut guard = lock_catalog(&self.catalog);
            f(&mut guard)
        }
    }

    fn with_catalog_ref<R>(&self, f: impl FnOnce(&Catalog) -> WireResult<R>) -> WireResult<R> {
        if let Some(txn) = &self.txn {
            f(txn)
        } else {
            let guard = lock_catalog(&self.catalog);
            f(&guard)
        }
    }

    fn execute_script(
        &mut self,
        script: &Script,
        params: &[SqlValue],
        param_types: &[ColType],
    ) -> WireResult<Vec<Output>> {
        if params.len() < script.params {
            return Err(SqlError::new(
                "08P01",
                format!(
                    "bind message supplies {} parameter(s), but statement requires {}",
                    params.len(),
                    script.params
                ),
            ));
        }
        let mut outputs = Vec::with_capacity(script.statements.len());
        for stmt in &script.statements {
            self.check_cancel()?;
            let result = if self.txn_failed && !matches!(stmt, Stmt::Rollback | Stmt::Commit) {
                Err(SqlError::new(
                    "25P02",
                    "current transaction is aborted, commands ignored until end of transaction block",
                ))
            } else {
                self.execute_stmt(stmt, params, param_types)
            };
            match result {
                Ok(output) => outputs.push(output),
                Err(err) => {
                    if self.txn.is_some() && !matches!(stmt, Stmt::Rollback | Stmt::Commit) {
                        self.txn_failed = true;
                    }
                    return Err(err);
                }
            }
        }
        Ok(outputs)
    }

    fn execute_stmt(
        &mut self,
        stmt: &Stmt,
        params: &[SqlValue],
        param_types: &[ColType],
    ) -> WireResult<Output> {
        match stmt {
            Stmt::Query(query) => {
                let (columns, rows) = self.with_catalog_ref(|catalog| {
                    execute_query(
                        query,
                        catalog,
                        params,
                        param_types,
                        self.dialect,
                        Some(&self.cancel),
                    )
                })?;
                Ok(Output::Rows(RecordSet { columns, rows }))
            }
            Stmt::Insert(insert) => self.exec_insert(insert, params, param_types),
            Stmt::Update(update) => self.exec_update(update, params, param_types),
            Stmt::Delete(delete) => self.exec_delete(delete, params, param_types),
            Stmt::CreateTable(create) => self.exec_create_table(create),
            Stmt::DropTable { if_exists, names } => {
                self.with_catalog(|catalog| {
                    for name in names {
                        let key = name.to_ascii_lowercase();
                        if catalog.remove(&key).is_none() && !*if_exists {
                            return Err(SqlError::undefined_table(format!(
                                "table \"{name}\" does not exist"
                            )));
                        }
                    }
                    Ok(())
                })?;
                Ok(command("DROP TABLE", 0))
            }
            Stmt::Truncate { names } => {
                self.with_catalog(|catalog| {
                    for name in names {
                        let key = name.to_ascii_lowercase();
                        let table = catalog.get_mut(&key).ok_or_else(|| {
                            SqlError::undefined_table(format!("table \"{name}\" does not exist"))
                        })?;
                        table.rows.clear();
                    }
                    Ok(())
                })?;
                Ok(command("TRUNCATE TABLE", 0))
            }
            Stmt::Begin => {
                if self.txn.is_none() {
                    let snapshot = lock_catalog(&self.catalog).clone();
                    self.txn = Some(snapshot);
                    self.txn_failed = false;
                }
                Ok(command("BEGIN", 0))
            }
            Stmt::Commit => {
                if let Some(txn) = self.txn.take() {
                    if self.txn_failed {
                        self.txn_failed = false;
                        return Ok(command("ROLLBACK", 0));
                    }
                    *lock_catalog(&self.catalog) = txn;
                    self.txn_failed = false;
                }
                Ok(command("COMMIT", 0))
            }
            Stmt::Rollback => {
                self.txn.take();
                self.txn_failed = false;
                Ok(command("ROLLBACK", 0))
            }
            Stmt::Set { name, value } => {
                let rendered = match value {
                    Some(expr) => {
                        let v = eval_expr(expr, &[], &[], params, &self.cancel)?;
                        value_text(&v)
                    }
                    None => String::new(),
                };
                self.vars
                    .insert(name.to_ascii_lowercase(), rendered.clone());
                Ok(Output::Command {
                    tag: "SET".to_string(),
                    affected: 0,
                })
            }
            Stmt::Show { name } => {
                let key = name.to_ascii_lowercase();
                let value = self
                    .vars
                    .get(&key)
                    .cloned()
                    .or_else(|| default_show_value(&key, self.dialect))
                    .unwrap_or_default();
                Ok(Output::Rows(RecordSet {
                    columns: vec![ColumnMeta {
                        name: key,
                        ty: ColType::Utf8,
                    }],
                    rows: vec![vec![SqlValue::Utf8(value)]],
                }))
            }
        }
    }

    fn exec_create_table(&mut self, create: &CreateTable) -> WireResult<Output> {
        let key = create.name.to_ascii_lowercase();
        self.with_catalog(|catalog| {
            if catalog.contains_key(&key) {
                if create.if_not_exists {
                    return Ok(());
                }
                return Err(SqlError::duplicate_table(format!(
                    "relation \"{}\" already exists",
                    create.name
                )));
            }
            let mut columns = Vec::with_capacity(create.columns.len());
            let mut seen = HashSet::new();
            for (index, def) in create.columns.iter().enumerate() {
                if !seen.insert(def.name.to_ascii_lowercase()) {
                    return Err(SqlError::new("42701", format!(
                        "column \"{}\" specified more than once",
                        def.name
                    )));
                }
                let default = match &def.default {
                    None => None,
                    Some(expr) => {
                        let value = eval_expr(expr, &[], &[], &[], &AtomicBool::new(false))?;
                        Some(coerce_value(value, value_type_to_coltype(def.ty), &def.name)?)
                    }
                };
                columns.push(Column {
                    name: def.name.clone(),
                    ty: value_type_to_coltype(def.ty),
                    nullable: def.nullable,
                    default,
                    auto_increment: def.auto_increment,
                });
                let _ = index;
            }
            if columns.is_empty() {
                return Err(SqlError::new(
                    "42P16",
                    "table must have at least one column",
                ));
            }
            let mut primary_key = Vec::new();
            for name in &create.primary_key {
                let idx = find_column_def(&columns, name)?;
                primary_key.push(idx);
            }
            let mut unique_keys = Vec::new();
            for key_cols in &create.unique_keys {
                let mut indexes = Vec::new();
                for name in key_cols {
                    indexes.push(find_column_def(&columns, name)?);
                }
                unique_keys.push(indexes);
            }
            for &idx in &primary_key {
                columns[idx].nullable = false;
            }
            for key_cols in &unique_keys {
                for &idx in key_cols {
                    columns[idx].nullable = false;
                }
            }
            catalog.insert(
                key,
                Table {
                    name: create.name.clone(),
                    columns,
                    rows: Vec::new(),
                    primary_key,
                    unique_keys,
                    next_auto: 1,
                },
            );
            Ok(())
        })?;
        Ok(command("CREATE TABLE", 0))
    }

    fn exec_insert(
        &mut self,
        insert: &Insert,
        params: &[SqlValue],
        param_types: &[ColType],
    ) -> WireResult<Output> {
        let dialect = self.dialect;
        let key = insert.table.to_ascii_lowercase();
        let (output, affected) = self.with_catalog(|catalog| {
            let column_defs = catalog
                .get(&key)
                .ok_or_else(|| {
                    SqlError::undefined_table(format!(
                        "relation \"{}\" does not exist",
                        insert.table
                    ))
                })?
                .columns
                .clone();
            let target_columns: Vec<usize> = match &insert.columns {
                None => (0..column_defs.len()).collect(),
                Some(names) => {
                    let mut out = Vec::with_capacity(names.len());
                    for name in names {
                        out.push(
                            column_defs
                                .iter()
                                .position(|column| column.name.eq_ignore_ascii_case(name))
                                .ok_or_else(|| {
                                    SqlError::undefined_column(format!(
                                        "column \"{name}\" does not exist in table \"{}\"",
                                        insert.table
                                    ))
                                })?,
                        );
                    }
                    out
                }
            };
            let mut source_rows: Vec<Vec<SqlValue>> = Vec::new();
            if insert.default_values {
                source_rows.push(Vec::new());
            } else if let Some(query) = &insert.source {
                let (_, rows) = execute_query(
                    query,
                    catalog,
                    params,
                    param_types,
                    dialect,
                    Some(&AtomicBool::new(false)),
                )?;
                source_rows = rows;
            } else {
                for row in &insert.rows {
                    if row.len() != target_columns.len() {
                        return Err(SqlError::new(
                            "42601",
                            format!(
                                "INSERT has {} expressions but {} target columns",
                                row.len(),
                                target_columns.len()
                            ),
                        ));
                    }
                    let mut evaluated = Vec::with_capacity(row.len());
                    for (value_expr, &col_idx) in row.iter().zip(&target_columns) {
                        let value = match value_expr {
                            Expr::Default => column_defs[col_idx]
                                .default
                                .clone()
                                .unwrap_or(SqlValue::Null),
                            _ => eval_expr(
                                value_expr,
                                &[],
                                &[],
                                params,
                                &AtomicBool::new(false),
                            )?,
                        };
                        evaluated.push(value);
                    }
                    source_rows.push(evaluated);
                }
            }
            let table = catalog.get_mut(&key).ok_or_else(|| {
                SqlError::undefined_table(format!("relation \"{}\" does not exist", insert.table))
            })?;

            let mut new_rows = Vec::with_capacity(source_rows.len());
            let mut next_auto = table.next_auto;
            for source in source_rows {
                let mut row: Vec<SqlValue> = table
                    .columns
                    .iter()
                    .map(|column| column.default.clone().unwrap_or(SqlValue::Null))
                    .collect();
                for (pos, &col_idx) in target_columns.iter().enumerate() {
                    row[col_idx] = source.get(pos).cloned().unwrap_or(SqlValue::Null);
                }
                for (col_idx, column) in table.columns.iter().enumerate() {
                    if column.auto_increment
                        && (row[col_idx].is_null() || !target_columns.contains(&col_idx))
                    {
                        row[col_idx] = SqlValue::Int64(next_auto);
                        next_auto += 1;
                    } else if column.auto_increment {
                        if let Some(v) = int_value(&row[col_idx]) {
                            next_auto = next_auto.max(v + 1);
                        }
                    }
                    row[col_idx] = coerce_value(row[col_idx].clone(), column.ty, &column.name)?;
                    if !column.nullable && row[col_idx].is_null() {
                        return Err(SqlError::new(
                            "23502",
                            format!(
                                "null value in column \"{}\" violates not-null constraint",
                                column.name
                            ),
                        ));
                    }
                }
                new_rows.push(row);
            }

            let mut candidate = table.rows.clone();
            candidate.extend(new_rows.iter().cloned());
            validate_table(table, &candidate)?;
            let affected = new_rows.len() as u64;
            let output = if insert.returning.is_empty() {
                None
            } else {
                let schema = table.schema(None);
                Some(project_returning(
                    &insert.returning,
                    &schema,
                    &new_rows,
                    params,
                    param_types,
                    &AtomicBool::new(false),
                )?)
            };
            table.rows = candidate;
            table.next_auto = next_auto;
            Ok((output, affected))
        })?;
        Ok(match output {
            Some((columns, rows)) => Output::Rows(RecordSet { columns, rows }),
            None => Output::Command {
                tag: format!("INSERT 0 {affected}"),
                affected,
            },
        })
    }

    fn exec_update(
        &mut self,
        update: &Update,
        params: &[SqlValue],
        param_types: &[ColType],
    ) -> WireResult<Output> {
        let key = update.table.to_ascii_lowercase();
        let (output, affected) = self.with_catalog(|catalog| {
            let table = catalog.get_mut(&key).ok_or_else(|| {
                SqlError::undefined_table(format!("relation \"{}\" does not exist", update.table))
            })?;
            let schema = table.schema(update.alias.as_deref());
            let mut assignment_indices = Vec::with_capacity(update.assignments.len());
            for (name, _) in &update.assignments {
                assignment_indices.push(table.column_index(name)?);
            }
            let mut rows = table.rows.clone();
            let mut returned_rows = Vec::new();
            let mut changed = 0u64;
            for row in &mut rows {
                let matched = match &update.filter {
                    None => true,
                    Some(filter) => truthy(&eval_expr(
                        filter,
                        &schema,
                        row,
                        params,
                        &AtomicBool::new(false),
                    )?),
                };
                if !matched {
                    continue;
                }
                let mut new_row = row.clone();
                for ((_, expr), &col_idx) in update.assignments.iter().zip(&assignment_indices) {
                    let value = match expr {
                        Expr::Default => table.columns[col_idx]
                            .default
                            .clone()
                            .unwrap_or(SqlValue::Null),
                        _ => eval_expr(expr, &schema, row, params, &AtomicBool::new(false))?,
                    };
                    let column = &table.columns[col_idx];
                    let value = coerce_value(value, column.ty, &column.name)?;
                    if !column.nullable && value.is_null() {
                        return Err(SqlError::new(
                            "23502",
                            format!(
                                "null value in column \"{}\" violates not-null constraint",
                                column.name
                            ),
                        ));
                    }
                    new_row[col_idx] = value;
                }
                returned_rows.push(new_row.clone());
                *row = new_row;
                changed += 1;
            }
            validate_table(table, &rows)?;
            table.rows = rows;
            let output = if update.returning.is_empty() {
                None
            } else {
                Some(project_returning(
                    &update.returning,
                    &schema,
                    &returned_rows,
                    params,
                    param_types,
                    &AtomicBool::new(false),
                )?)
            };
            Ok((output, changed))
        })?;
        Ok(match output {
            Some((columns, rows)) => Output::Rows(RecordSet { columns, rows }),
            None => Output::Command {
                tag: format!("UPDATE {affected}"),
                affected,
            },
        })
    }

    fn exec_delete(
        &mut self,
        delete: &Delete,
        params: &[SqlValue],
        param_types: &[ColType],
    ) -> WireResult<Output> {
        let key = delete.table.to_ascii_lowercase();
        let (output, affected) = self.with_catalog(|catalog| {
            let table = catalog.get_mut(&key).ok_or_else(|| {
                SqlError::undefined_table(format!("relation \"{}\" does not exist", delete.table))
            })?;
            let schema = table.schema(delete.alias.as_deref());
            let mut kept = Vec::with_capacity(table.rows.len());
            let mut removed = Vec::new();
            for row in &table.rows {
                let matched = match &delete.filter {
                    None => true,
                    Some(filter) => truthy(&eval_expr(
                        filter,
                        &schema,
                        row,
                        params,
                        &AtomicBool::new(false),
                    )?),
                };
                if matched {
                    removed.push(row.clone());
                } else {
                    kept.push(row.clone());
                }
            }
            let affected = removed.len() as u64;
            let output = if delete.returning.is_empty() {
                None
            } else {
                Some(project_returning(
                    &delete.returning,
                    &schema,
                    &removed,
                    params,
                    param_types,
                    &AtomicBool::new(false),
                )?)
            };
            table.rows = kept;
            Ok((output, affected))
        })?;
        Ok(match output {
            Some((columns, rows)) => Output::Rows(RecordSet { columns, rows }),
            None => Output::Command {
                tag: format!("DELETE {affected}"),
                affected,
            },
        })
    }
}

fn command(tag: impl Into<String>, affected: u64) -> Output {
    Output::Command {
        tag: tag.into(),
        affected,
    }
}

fn default_show_value(name: &str, dialect: SqlDialect) -> Option<String> {
    Some(match name {
        "server_version" => match dialect {
            SqlDialect::Pg => "17.2 (dendro 0.1)".to_string(),
            SqlDialect::MySql => "8.0.36-dendro".to_string(),
        },
        "server_encoding" | "client_encoding" => "UTF8".to_string(),
        "standard_conforming_strings" | "integer_datetimes" => "on".to_string(),
        "transaction_isolation" => "read committed".to_string(),
        "timezone" => "UTC".to_string(),
        _ => return None,
    })
}

impl WireSession for GatewaySession {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        self.check_cancel()?;
        let script = match parse_statements(sql, self.wire_dialect()) {
            Ok(script) => script,
            Err(err) => {
                if self.txn.is_some() {
                    self.txn_failed = true;
                }
                return Err(parse_error_to_sql(err));
            }
        };
        self.execute_script(&script, &[], &[])
    }

    fn set_dialect(&mut self, dialect: SqlDialect) {
        self.dialect = dialect;
    }

    fn set_user(&mut self, user: &str) {
        self.user = user.to_string();
    }

    fn cancel_token(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    fn prepare(&mut self, name: &str, sql: &str, hint: &[ColType]) -> WireResult<PrepareMeta> {
        let script = parse_statements(sql, self.wire_dialect()).map_err(parse_error_to_sql)?;
        if script.statements.is_empty() {
            return Err(SqlError::syntax("empty prepared statement"));
        }
        if script.statements.len() != 1 {
            return Err(SqlError::syntax(
                "prepared statements must contain exactly one SQL statement",
            ));
        }
        let param_types = self.infer_param_types(&script, hint)?;
        let result_columns = self.describe_prepared(&script.statements[0], &param_types)?;
        let meta = PrepareMeta {
            param_types,
            result_columns,
        };
        self.prepared.insert(
            name.to_string(),
            Prepared {
                script,
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn exec_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        let prepared = self.prepared.get(name).cloned().ok_or_else(|| {
            SqlError::new(
                "26000",
                format!("prepared statement \"{name}\" does not exist"),
            )
        })?;
        self.check_cancel()?;
        let mut outputs = if self.txn_failed {
            return Err(SqlError::new(
                "25P02",
                "current transaction is aborted, commands ignored until end of transaction block",
            ));
        } else {
            self.execute_script(&prepared.script, params, &prepared.meta.param_types)?
        };
        if outputs.len() != 1 {
            return Err(SqlError::internal(format!(
                "prepared statement produced {} outputs",
                outputs.len()
            )));
        }
        Ok(outputs.remove(0))
    }

    fn close_prepared(&mut self, name: &str) {
        self.prepared.remove(name);
    }

    fn reset(&mut self) {
        self.prepared.clear();
        self.vars.clear();
        self.txn.take();
        self.txn_failed = false;
        self.cancel.store(false, AtomicOrdering::Release);
    }

    fn txn_status(&self) -> u8 {
        if self.txn_failed {
            b'E'
        } else if self.txn.is_some() {
            b'T'
        } else {
            b'I'
        }
    }
}

impl GatewaySession {
    fn infer_param_types(&self, script: &Script, hint: &[ColType]) -> WireResult<Vec<ColType>> {
        let mut types = vec![ColType::Utf8; script.params];
        let mut from_hint = vec![false; script.params];
        for (i, ty) in hint.iter().take(script.params).enumerate() {
            types[i] = *ty;
            from_hint[i] = true;
        }
        for stmt in &script.statements {
            self.walk_stmt_for_param_types(stmt, &mut types, &from_hint)?;
        }
        Ok(types)
    }

    fn walk_stmt_for_param_types(
        &self,
        stmt: &Stmt,
        types: &mut [ColType],
        from_hint: &[bool],
    ) -> WireResult<()> {
        let mut visit = |expr: &Expr| {
            visit_param_casts(expr, types, from_hint);
        };
        match stmt {
            Stmt::Query(query) => {
                for item in &query.items {
                    if let SelectItem::Expr { expr, .. } = item {
                        visit(expr);
                    }
                }
                if let Some(filter) = &query.filter {
                    visit(filter);
                }
                for expr in &query.group_by {
                    visit(expr);
                }
                if let Some(having) = &query.having {
                    visit(having);
                }
                for item in &query.order_by {
                    visit(&item.expr);
                }
            }
            Stmt::Insert(insert) => {
                for row in &insert.rows {
                    for expr in row {
                        visit(expr);
                    }
                }
            }
            Stmt::Update(update) => {
                for (_, expr) in &update.assignments {
                    visit(expr);
                }
                if let Some(filter) = &update.filter {
                    visit(filter);
                }
            }
            Stmt::Delete(delete) => {
                if let Some(filter) = &delete.filter {
                    visit(filter);
                }
            }
            Stmt::CreateTable(create) => {
                for column in &create.columns {
                    if let Some(default) = &column.default {
                        visit(default);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn describe_prepared(&self, stmt: &Stmt, param_types: &[ColType]) -> WireResult<Vec<ColumnMeta>> {
        self.with_catalog_ref(|catalog| match stmt {
            Stmt::Query(query) => describe_query(query, catalog, param_types),
            Stmt::Insert(insert) => {
                let table = catalog.get(&insert.table.to_ascii_lowercase()).ok_or_else(|| {
                    SqlError::undefined_table(format!(
                        "relation \"{}\" does not exist",
                        insert.table
                    ))
                })?;
                if insert.returning.is_empty() {
                    Ok(Vec::new())
                } else {
                    describe_items(&insert.returning, &table.schema(None), param_types)
                }
            }
            Stmt::Update(update) => {
                let table = catalog.get(&update.table.to_ascii_lowercase()).ok_or_else(|| {
                    SqlError::undefined_table(format!(
                        "relation \"{}\" does not exist",
                        update.table
                    ))
                })?;
                if update.returning.is_empty() {
                    Ok(Vec::new())
                } else {
                    describe_items(
                        &update.returning,
                        &table.schema(update.alias.as_deref()),
                        param_types,
                    )
                }
            }
            Stmt::Delete(delete) => {
                let table = catalog.get(&delete.table.to_ascii_lowercase()).ok_or_else(|| {
                    SqlError::undefined_table(format!(
                        "relation \"{}\" does not exist",
                        delete.table
                    ))
                })?;
                if delete.returning.is_empty() {
                    Ok(Vec::new())
                } else {
                    describe_items(
                        &delete.returning,
                        &table.schema(delete.alias.as_deref()),
                        param_types,
                    )
                }
            }
            _ => Ok(Vec::new()),
        })
    }
}

fn visit_param_casts(expr: &Expr, types: &mut [ColType], from_hint: &[bool]) {
    match expr {
        Expr::Cast { expr, ty } => {
            if let Expr::Param(index) = &**expr {
                if let Some(slot) = types.get_mut(*index) {
                    if !from_hint.get(*index).copied().unwrap_or(false) {
                        *slot = value_type_to_coltype(*ty);
                    }
                }
            }
            visit_param_casts(expr, types, from_hint);
        }
        Expr::Unary { expr, .. } => visit_param_casts(expr, types, from_hint),
        Expr::Binary { left, right, .. } => {
            visit_param_casts(left, types, from_hint);
            visit_param_casts(right, types, from_hint);
        }
        Expr::IsNull { expr, .. } | Expr::IsTruth { expr, .. } => {
            visit_param_casts(expr, types, from_hint)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            visit_param_casts(expr, types, from_hint);
            visit_param_casts(low, types, from_hint);
            visit_param_casts(high, types, from_hint);
        }
        Expr::InList { expr, items, .. } => {
            visit_param_casts(expr, types, from_hint);
            for item in items {
                visit_param_casts(item, types, from_hint);
            }
        }
        Expr::Like { expr, pattern, .. } => {
            visit_param_casts(expr, types, from_hint);
            visit_param_casts(pattern, types, from_hint);
        }
        Expr::Func { args, .. } => {
            for arg in args {
                visit_param_casts(arg, types, from_hint);
            }
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
        } => {
            if let Some(operand) = operand {
                visit_param_casts(operand, types, from_hint);
            }
            for (when, then) in whens {
                visit_param_casts(when, types, from_hint);
                visit_param_casts(then, types, from_hint);
            }
            if let Some(else_expr) = else_expr {
                visit_param_casts(else_expr, types, from_hint);
            }
        }
        _ => {}
    }
}

fn parse_error_to_sql(err: dendro_parse::ParseError) -> SqlError {
    SqlError::new(err.sqlstate(), err.to_string())
}

// ---------------------------------------------------------------------------
// Query evaluation
// ---------------------------------------------------------------------------

fn execute_query(
    query: &Query,
    catalog: &Catalog,
    params: &[SqlValue],
    param_types: &[ColType],
    _dialect: SqlDialect,
    cancel: Option<&AtomicBool>,
) -> WireResult<(Vec<ColumnMeta>, Vec<Vec<SqlValue>>)> {
    let cancel_flag = cancel;
    if let Some(flag) = cancel_flag {
        if flag.load(AtomicOrdering::Acquire) {
            return Err(SqlError::new(
                "57014",
                "canceling statement due to user request",
            ));
        }
    }
    let relation = match &query.from {
        None => Relation {
            schema: Vec::new(),
            rows: vec![Vec::new()],
        },
        Some(table_ref) => eval_table_ref(table_ref, catalog, params, cancel_flag)?,
    };

    // Filter rows first.
    let mut filtered = Vec::with_capacity(relation.rows.len());
    for row in &relation.rows {
        if let Some(flag) = cancel_flag {
            if flag.load(AtomicOrdering::Acquire) {
                return Err(SqlError::new(
                    "57014",
                    "canceling statement due to user request",
                ));
            }
        }
        let keep = match &query.filter {
            None => true,
            Some(filter) => truthy(&eval_expr(
                filter,
                &relation.schema,
                row,
                params,
                &AtomicBool::new(false),
            )?),
        };
        if keep {
            filtered.push(row.clone());
        }
    }

    let output_columns = describe_items(&query.items, &relation.schema, param_types)?;
    let projections = expand_items(&query.items, &relation.schema, param_types)?;
    let grouped = !query.group_by.is_empty()
        || query.having.is_some()
        || item_has_aggregate(&query.items)
        || query
            .having
            .as_ref()
            .is_some_and(expr_has_aggregate);

    let mut output: Vec<(Vec<SqlValue>, Vec<SqlValue>)> = Vec::new();

    if grouped {
        let groups = build_groups(&query.group_by, &projections, &relation, params)?;
        for group in groups {
            if group.is_empty() && query.group_by.is_empty() {
                // Aggregate over zero rows still produces one row.
            }
            if let Some(having) = &query.having {
                let value = eval_expr_group(having, &relation.schema, &group, params)?;
                if !truthy(&value) {
                    continue;
                }
            }
            let mut out_row = Vec::with_capacity(projections.len());
            for projection in &projections {
                let value = eval_expr_group(
                    &projection.expr,
                    &relation.schema,
                    &group,
                    params,
                )?;
                out_row.push(normalize_value(&value, projection.ty));
            }
            let order_keys = eval_order_keys_group(
                &query.order_by,
                &projections,
                &relation.schema,
                &group,
                params,
                &out_row,
            )?;
            output.push((out_row, order_keys));
        }
    } else {
        for row in filtered {
            let mut out_row = Vec::with_capacity(projections.len());
            for projection in &projections {
                let value = eval_expr(
                    &projection.expr,
                    &relation.schema,
                    &row,
                    params,
                    &AtomicBool::new(false),
                )?;
                out_row.push(normalize_value(&value, projection.ty));
            }
            let order_keys =
                eval_order_keys_row(&query.order_by, &projections, &relation.schema, &row, params, &out_row)?;
            output.push((out_row, order_keys));
        }
    }

    // DISTINCT.
    if query.distinct {
        let mut seen = HashSet::new();
        output.retain(|(row, _)| seen.insert(row_key(row)));
    }

    // ORDER BY.
    if !query.order_by.is_empty() {
        let directions: Vec<(bool, bool)> = query
            .order_by
            .iter()
            .map(|item| {
                let nulls_first = item
                    .nulls_first
                    .unwrap_or_else(|| item.desc); // PG default: NULLs are large
                (item.desc, nulls_first)
            })
            .collect();
        output.sort_by(|(_, keys_a), (_, keys_b)| {
            for (index, (desc, nulls_first)) in directions.iter().enumerate() {
                let a = keys_a.get(index).unwrap_or(&SqlValue::Null);
                let b = keys_b.get(index).unwrap_or(&SqlValue::Null);
                let ord = compare_for_sort(a, b, *nulls_first);
                if ord != Ordering::Equal {
                    return if *desc { ord.reverse() } else { ord };
                }
            }
            Ordering::Equal
        });
    }

    // LIMIT / OFFSET.
    let offset = match &query.offset {
        None => 0usize,
        Some(expr) => {
            let value = eval_expr(expr, &[], &[], params, &AtomicBool::new(false))?;
            non_negative_usize(&value, "OFFSET")?
        }
    };
    let limit = match &query.limit {
        None => None,
        Some(expr) => {
            let value = eval_expr(expr, &[], &[], params, &AtomicBool::new(false))?;
            Some(non_negative_usize(&value, "LIMIT")?)
        }
    };
    let rows: Vec<Vec<SqlValue>> = output
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|(row, _)| row)
        .collect();
    Ok((
        output_columns
            .into_iter()
            .map(|p| ColumnMeta {
                name: p.name,
                ty: p.ty,
            })
            .collect(),
        rows,
    ))
}


#[derive(Clone)]
struct Projection {
    name: String,
    expr: Expr,
    ty: ColType,
}

fn expand_items(
    items: &[SelectItem],
    schema: &[ColBinding],
    param_types: &[ColType],
) -> WireResult<Vec<Projection>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard { table } => {
                let mut matched = false;
                for binding in schema {
                    if let Some(qualifier) = table {
                        if !binding
                            .table
                            .as_deref()
                            .is_some_and(|t| t.eq_ignore_ascii_case(qualifier))
                        {
                            continue;
                        }
                    }
                    matched = true;
                    out.push(Projection {
                        name: binding.name.clone(),
                        expr: Expr::Column {
                            table: binding.table.clone(),
                            name: binding.name.clone(),
                        },
                        ty: binding.ty,
                    });
                }
                if !matched {
                    if let Some(qualifier) = table {
                        return Err(SqlError::new(
                            "42P01",
                            format!("missing FROM-clause entry for table \"{qualifier}\""),
                        ));
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let ty = infer_expr_type(expr, schema, param_types)?;
                let name = alias
                    .clone()
                    .unwrap_or_else(|| default_column_name(expr, schema));
                out.push(Projection {
                    name,
                    expr: expr.clone(),
                    ty,
                });
            }
        }
    }
    Ok(out)
}

fn describe_items(
    items: &[SelectItem],
    schema: &[ColBinding],
    param_types: &[ColType],
) -> WireResult<Vec<ColumnMeta>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard { table } => {
                let mut matched = false;
                for binding in schema {
                    if let Some(qualifier) = table {
                        if !binding
                            .table
                            .as_deref()
                            .is_some_and(|t| t.eq_ignore_ascii_case(qualifier))
                        {
                            continue;
                        }
                    }
                    matched = true;
                    out.push(ColumnMeta {
                        name: binding.name.clone(),
                        ty: binding.ty,
                    });
                }
                if !matched {
                    if let Some(qualifier) = table {
                        return Err(SqlError::new(
                            "42P01",
                            format!("missing FROM-clause entry for table \"{qualifier}\""),
                        ));
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let ty = infer_expr_type(expr, schema, param_types)?;
                let name = alias
                    .clone()
                    .unwrap_or_else(|| default_column_name(expr, schema));
                out.push(ColumnMeta { name, ty });
            }
        }
    }
    Ok(out)
}

fn describe_query(
    query: &Query,
    catalog: &Catalog,
    param_types: &[ColType],
) -> WireResult<Vec<ColumnMeta>> {
    let schema = match &query.from {
        None => Vec::new(),
        Some(table_ref) => table_ref_schema(table_ref, catalog)?,
    };
    describe_items(&query.items, &schema, param_types)
}

fn table_ref_schema(table_ref: &TableRef, catalog: &Catalog) -> WireResult<Vec<ColBinding>> {
    match table_ref {
        TableRef::Table { name, alias } => {
            let table = catalog.get(&name.to_ascii_lowercase()).ok_or_else(|| {
                SqlError::undefined_table(format!("relation \"{name}\" does not exist"))
            })?;
            Ok(table.schema(alias.as_deref()))
        }
        TableRef::Join { left, right, .. } => {
            let mut schema = table_ref_schema(left, catalog)?;
            schema.extend(table_ref_schema(right, catalog)?);
            Ok(schema)
        }
    }
}

fn eval_table_ref(
    table_ref: &TableRef,
    catalog: &Catalog,
    params: &[SqlValue],
    cancel: Option<&AtomicBool>,
) -> WireResult<Relation> {
    match table_ref {
        TableRef::Table { name, alias } => {
            let table = catalog.get(&name.to_ascii_lowercase()).ok_or_else(|| {
                SqlError::undefined_table(format!("relation \"{name}\" does not exist"))
            })?;
            Ok(Relation {
                schema: table.schema(alias.as_deref()),
                rows: table.rows.clone(),
            })
        }
        TableRef::Join {
            left,
            right,
            kind,
            on,
        } => {
            let left_relation = eval_table_ref(left, catalog, params, cancel)?;
            let right_relation = eval_table_ref(right, catalog, params, cancel)?;
            let mut schema = left_relation.schema.clone();
            schema.extend(right_relation.schema.clone());
            let null_left = vec![SqlValue::Null; left_relation.schema.len()];
            let null_right = vec![SqlValue::Null; right_relation.schema.len()];
            let mut rows = Vec::new();
            let mut right_matched = vec![false; right_relation.rows.len()];
            for left_row in &left_relation.rows {
                let mut matched = false;
                for (right_index, right_row) in right_relation.rows.iter().enumerate() {
                    let mut combined = left_row.clone();
                    combined.extend(right_row.iter().cloned());
                    let passes = match on {
                        None => true,
                        Some(expr) => truthy(&eval_expr(
                            expr,
                            &schema,
                            &combined,
                            params,
                            cancel.unwrap_or(&AtomicBool::new(false)),
                        )?),
                    };
                    if passes {
                        matched = true;
                        right_matched[right_index] = true;
                        rows.push(combined);
                    }
                }
                if !matched && matches!(kind, JoinKind::Left | JoinKind::Full) {
                    let mut combined = left_row.clone();
                    combined.extend(null_right.iter().cloned());
                    rows.push(combined);
                }
            }
            if matches!(kind, JoinKind::Right | JoinKind::Full) {
                for (right_index, right_row) in right_relation.rows.iter().enumerate() {
                    if !right_matched[right_index] {
                        let mut combined = null_left.clone();
                        combined.extend(right_row.iter().cloned());
                        rows.push(combined);
                    }
                }
            }
            Ok(Relation { schema, rows })
        }
    }
}

fn project_returning(
    items: &[SelectItem],
    schema: &[ColBinding],
    rows: &[Vec<SqlValue>],
    params: &[SqlValue],
    param_types: &[ColType],
    cancel: &AtomicBool,
) -> WireResult<(Vec<ColumnMeta>, Vec<Vec<SqlValue>>)> {
    let columns = describe_items(items, schema, param_types)?;
    let projections = expand_items(items, schema, param_types)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if cancel.load(AtomicOrdering::Acquire) {
            return Err(SqlError::new(
                "57014",
                "canceling statement due to user request",
            ));
        }
        let mut out_row = Vec::with_capacity(projections.len());
        for projection in &projections {
            let value = eval_expr(&projection.expr, schema, row, params, cancel)?;
            out_row.push(normalize_value(&value, projection.ty));
        }
        out.push(out_row);
    }
    Ok((columns, out))
}

fn build_groups(
    group_by: &[Expr],
    projections: &[Projection],
    relation: &Relation,
    params: &[SqlValue],
) -> WireResult<Vec<Vec<Vec<SqlValue>>>> {
    if group_by.is_empty() {
        return Ok(vec![relation.rows.clone()]);
    }
    let mut keys: Vec<String> = Vec::new();
    let mut groups: Vec<Vec<Vec<SqlValue>>> = Vec::new();
    for row in &relation.rows {
        let mut key_values = Vec::with_capacity(group_by.len());
        for expr in group_by {
            let actual = match expr {
                Expr::Position(pos) => projections
                    .get(pos.saturating_sub(1))
                    .ok_or_else(|| SqlError::new("42P10", "GROUP BY position out of range"))?
                    .expr
                    .clone(),
                other => other.clone(),
            };
            let value = eval_expr(
                &actual,
                &relation.schema,
                row,
                params,
                &AtomicBool::new(false),
            )?;
            key_values.push(value);
        }
        let key = row_key(&key_values);
        if let Some(index) = keys.iter().position(|existing| *existing == key) {
            groups[index].push(row.clone());
        } else {
            keys.push(key);
            groups.push(vec![row.clone()]);
        }
    }
    Ok(groups)
}

fn item_has_aggregate(items: &[SelectItem]) -> bool {
    items.iter().any(|item| match item {
        SelectItem::Wildcard { .. } => false,
        SelectItem::Expr { expr, .. } => expr_has_aggregate(expr),
    })
}

fn expr_has_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Func { name, args, .. } => is_aggregate(name) || args.iter().any(expr_has_aggregate),
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } => expr_has_aggregate(expr),
        Expr::Binary { left, right, .. } => expr_has_aggregate(left) || expr_has_aggregate(right),
        Expr::IsNull { expr, .. } | Expr::IsTruth { expr, .. } => expr_has_aggregate(expr),
        Expr::Between {
            expr, low, high, ..
        } => expr_has_aggregate(expr) || expr_has_aggregate(low) || expr_has_aggregate(high),
        Expr::InList { expr, items, .. } => {
            expr_has_aggregate(expr) || items.iter().any(expr_has_aggregate)
        }
        Expr::Like { expr, pattern, .. } => {
            expr_has_aggregate(expr) || expr_has_aggregate(pattern)
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| expr_has_aggregate(e))
                || whens
                    .iter()
                    .any(|(w, t)| expr_has_aggregate(w) || expr_has_aggregate(t))
                || else_expr.as_ref().is_some_and(|e| expr_has_aggregate(e))
        }
        _ => false,
    }
}

fn is_aggregate(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "count" | "sum" | "avg" | "min" | "max"
    )
}

fn eval_expr_group(
    expr: &Expr,
    schema: &[ColBinding],
    rows: &[Vec<SqlValue>],
    params: &[SqlValue],
) -> WireResult<SqlValue> {
    match expr {
        Expr::Func {
            name,
            args,
            distinct,
            star,
        } if is_aggregate(name) => {
            eval_aggregate(name, args, *distinct, *star, schema, rows, params)
        }
        Expr::Unary { op, expr } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            eval_unary(*op, value)
        }
        Expr::Binary { op, left, right } => {
            let l = eval_expr_group(left, schema, rows, params)?;
            let r = eval_expr_group(right, schema, rows, params)?;
            eval_binary(*op, l, r)
        }
        Expr::IsNull { expr, negated } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            Ok(SqlValue::Bool(value.is_null() != *negated))
        }
        Expr::IsTruth {
            expr,
            negated,
            value,
        } => {
            let v = eval_expr_group(expr, schema, rows, params)?;
            let result = match value {
                Some(true) => truthy(&v),
                Some(false) => matches!(v, SqlValue::Bool(false))
                    || matches!(v, SqlValue::Int32(0))
                    || matches!(v, SqlValue::Int64(0)),
                None => v.is_null(),
            };
            Ok(SqlValue::Bool(result != *negated))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            let low = eval_expr_group(low, schema, rows, params)?;
            let high = eval_expr_group(high, schema, rows, params)?;
            eval_between(value, low, high, *negated)
        }
        Expr::InList {
            expr,
            items,
            negated,
        } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(eval_expr_group(item, schema, rows, params)?);
            }
            eval_in_list(value, &values, *negated)
        }
        Expr::Like {
            expr,
            pattern,
            negated,
            escape,
            case_insensitive,
        } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            let pattern = eval_expr_group(pattern, schema, rows, params)?;
            eval_like(value, pattern, *negated, *escape, *case_insensitive)
        }
        Expr::Cast { expr, ty } => {
            let value = eval_expr_group(expr, schema, rows, params)?;
            cast_value(value, *ty)
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
        } => {
            let operand_value = match operand {
                Some(operand) => Some(eval_expr_group(operand, schema, rows, params)?),
                None => None,
            };
            for (when, then) in whens {
                let matched = match &operand_value {
                    Some(value) => {
                        let candidate = eval_expr_group(when, schema, rows, params)?;
                        matches!(
                            eval_binary(BinOp::Eq, value.clone(), candidate)?,
                            SqlValue::Bool(true)
                        )
                    }
                    None => truthy(&eval_expr_group(when, schema, rows, params)?),
                };
                if matched {
                    return eval_expr_group(then, schema, rows, params);
                }
            }
            match else_expr {
                Some(else_expr) => eval_expr_group(else_expr, schema, rows, params),
                None => Ok(SqlValue::Null),
            }
        }
        Expr::Func { name, args, .. } => {
            let mut values = Vec::with_capacity(args.len());
            for arg in args {
                values.push(eval_expr_group(arg, schema, rows, params)?);
            }
            eval_scalar_function(name, values)
        }
        other => {
            if let Some(row) = rows.first() {
                eval_expr(other, schema, row, params, &AtomicBool::new(false))
            } else {
                let empty = vec![SqlValue::Null; schema.len()];
                eval_expr(other, schema, &empty, params, &AtomicBool::new(false))
            }
        }
    }
}

fn eval_aggregate(
    name: &str,
    args: &[Expr],
    distinct: bool,
    star: bool,
    schema: &[ColBinding],
    rows: &[Vec<SqlValue>],
    params: &[SqlValue],
) -> WireResult<SqlValue> {
    let lower = name.to_ascii_lowercase();
    if lower == "count" && (star || args.is_empty()) {
        return Ok(SqlValue::Int64(rows.len() as i64));
    }
    let arg = args
        .first()
        .ok_or_else(|| SqlError::new("42809", format!("{name}() requires an argument")))?;
    let mut values = Vec::new();
    for row in rows {
        let value = eval_expr(arg, schema, row, params, &AtomicBool::new(false))?;
        if !value.is_null() {
            values.push(value);
        }
    }
    if distinct {
        let mut seen = HashSet::new();
        values.retain(|value| seen.insert(value_key(value)));
    }
    match lower.as_str() {
        "count" => Ok(SqlValue::Int64(values.len() as i64)),
        "sum" => {
            if values.is_empty() {
                return Ok(SqlValue::Null);
            }
            let float = values
                .iter()
                .any(|v| matches!(v, SqlValue::Float64(_) | SqlValue::Utf8(_)));
            if float {
                let sum: f64 = values
                    .iter()
                    .map(numeric_f64)
                    .collect::<WireResult<Vec<_>>>()?
                    .into_iter()
                    .sum();
                Ok(SqlValue::Float64(sum))
            } else {
                let mut sum = 0i64;
                for value in &values {
                    sum = sum
                        .checked_add(int_value(value).unwrap_or(0))
                        .ok_or_else(|| SqlError::new("22003", "numeric value out of range"))?;
                }
                Ok(SqlValue::Int64(sum))
            }
        }
        "avg" => {
            if values.is_empty() {
                return Ok(SqlValue::Null);
            }
            let mut sum = 0.0f64;
            for value in &values {
                sum += numeric_f64(value)?;
            }
            Ok(SqlValue::Float64(sum / values.len() as f64))
        }
        "min" | "max" => {
            let mut best: Option<SqlValue> = None;
            for value in values {
                match &best {
                    None => best = Some(value),
                    Some(current) => {
                        let ord = compare_values(&value, current)?;
                        let take = if lower == "min" {
                            ord == Ordering::Less
                        } else {
                            ord == Ordering::Greater
                        };
                        if take {
                            best = Some(value);
                        }
                    }
                }
            }
            Ok(best.unwrap_or(SqlValue::Null))
        }
        _ => Err(SqlError::new(
            "42809",
            format!("unknown aggregate function {name}"),
        )),
    }
}

fn eval_order_keys_row(
    order_by: &[OrderItem],
    projections: &[Projection],
    schema: &[ColBinding],
    row: &[SqlValue],
    params: &[SqlValue],
    out_row: &[SqlValue],
) -> WireResult<Vec<SqlValue>> {
    let mut keys = Vec::with_capacity(order_by.len());
    for item in order_by {
        let value = match &item.expr {
            Expr::Position(pos) => out_row
                .get(pos.saturating_sub(1))
                .cloned()
                .ok_or_else(|| SqlError::new("42P10", "ORDER BY position out of range"))?,
            Expr::Column { table: None, name } => {
                if let Some(index) = projections
                    .iter()
                    .position(|p| p.name.eq_ignore_ascii_case(name))
                {
                    out_row[index].clone()
                } else {
                    eval_expr(&item.expr, schema, row, params, &AtomicBool::new(false))?
                }
            }
            other => eval_expr(other, schema, row, params, &AtomicBool::new(false))?,
        };
        keys.push(value);
    }
    Ok(keys)
}

fn eval_order_keys_group(
    order_by: &[OrderItem],
    projections: &[Projection],
    schema: &[ColBinding],
    group: &[Vec<SqlValue>],
    params: &[SqlValue],
    out_row: &[SqlValue],
) -> WireResult<Vec<SqlValue>> {
    let mut keys = Vec::with_capacity(order_by.len());
    for item in order_by {
        let value = match &item.expr {
            Expr::Position(pos) => out_row
                .get(pos.saturating_sub(1))
                .cloned()
                .ok_or_else(|| SqlError::new("42P10", "ORDER BY position out of range"))?,
            Expr::Column { table: None, name } => {
                if let Some(index) = projections
                    .iter()
                    .position(|p| p.name.eq_ignore_ascii_case(name))
                {
                    out_row[index].clone()
                } else {
                    eval_expr_group(&item.expr, schema, group, params)?
                }
            }
            other => eval_expr_group(other, schema, group, params)?,
        };
        keys.push(value);
    }
    Ok(keys)
}

// ---------------------------------------------------------------------------
// Expression evaluation
// ---------------------------------------------------------------------------

fn eval_expr(
    expr: &Expr,
    schema: &[ColBinding],
    row: &[SqlValue],
    params: &[SqlValue],
    cancel: &AtomicBool,
) -> WireResult<SqlValue> {
    if cancel.load(AtomicOrdering::Acquire) {
        return Err(SqlError::new(
            "57014",
            "canceling statement due to user request",
        ));
    }
    match expr {
        Expr::Null | Expr::Default => Ok(SqlValue::Null),
        Expr::Bool(value) => Ok(SqlValue::Bool(*value)),
        Expr::Int(value) => {
            if let Ok(v) = i32::try_from(*value) {
                Ok(SqlValue::Int32(v))
            } else {
                Ok(SqlValue::Int64(*value))
            }
        }
        Expr::Float(value) => Ok(SqlValue::Float64(*value)),
        Expr::Str(value) => Ok(SqlValue::Utf8(value.clone())),
        Expr::Bytes(value) => Ok(SqlValue::Bytes(value.clone())),
        Expr::Position(_) => Err(SqlError::new("42601", "positional reference is not valid here")),
        Expr::Param(index) => Ok(params.get(*index).cloned().unwrap_or(SqlValue::Null)),
        Expr::Column { table, name } => {
            let (idx, _) = resolve_column(schema, table.as_deref(), name)?;
            Ok(row.get(idx).cloned().unwrap_or(SqlValue::Null))
        }
        Expr::Unary { op, expr } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            eval_unary(*op, value)
        }
        Expr::Binary { op, left, right } => {
            let l = eval_expr(left, schema, row, params, cancel)?;
            let r = eval_expr(right, schema, row, params, cancel)?;
            eval_binary(*op, l, r)
        }
        Expr::IsNull { expr, negated } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            Ok(SqlValue::Bool(value.is_null() != *negated))
        }
        Expr::IsTruth {
            expr,
            negated,
            value,
        } => {
            let v = eval_expr(expr, schema, row, params, cancel)?;
            let result = match value {
                Some(true) => truthy(&v),
                Some(false) => matches!(v, SqlValue::Bool(false))
                    || matches!(v, SqlValue::Int32(0))
                    || matches!(v, SqlValue::Int64(0)),
                None => v.is_null(),
            };
            Ok(SqlValue::Bool(result != *negated))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            let low = eval_expr(low, schema, row, params, cancel)?;
            let high = eval_expr(high, schema, row, params, cancel)?;
            eval_between(value, low, high, *negated)
        }
        Expr::InList {
            expr,
            items,
            negated,
        } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(eval_expr(item, schema, row, params, cancel)?);
            }
            eval_in_list(value, &values, *negated)
        }
        Expr::Like {
            expr,
            pattern,
            negated,
            escape,
            case_insensitive,
        } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            let pattern = eval_expr(pattern, schema, row, params, cancel)?;
            eval_like(value, pattern, *negated, *escape, *case_insensitive)
        }
        Expr::Func {
            name, args, star, ..
        } => {
            if is_aggregate(name) {
                return Err(SqlError::new(
                    "42803",
                    format!("aggregate function {name} is not allowed here"),
                ));
            }
            let mut values = Vec::with_capacity(args.len());
            for arg in args {
                values.push(eval_expr(arg, schema, row, params, cancel)?);
            }
            if *star {
                return Err(SqlError::new("42601", "`*` is only valid in COUNT(*)"));
            }
            eval_scalar_function(name, values)
        }
        Expr::Cast { expr, ty } => {
            let value = eval_expr(expr, schema, row, params, cancel)?;
            cast_value(value, *ty)
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
        } => {
            let operand_value = match operand {
                Some(operand) => Some(eval_expr(operand, schema, row, params, cancel)?),
                None => None,
            };
            for (when, then) in whens {
                let matched = match &operand_value {
                    Some(value) => {
                        let candidate = eval_expr(when, schema, row, params, cancel)?;
                        matches!(
                            eval_binary(BinOp::Eq, value.clone(), candidate)?,
                            SqlValue::Bool(true)
                        )
                    }
                    None => truthy(&eval_expr(when, schema, row, params, cancel)?),
                };
                if matched {
                    return eval_expr(then, schema, row, params, cancel);
                }
            }
            match else_expr {
                Some(else_expr) => eval_expr(else_expr, schema, row, params, cancel),
                None => Ok(SqlValue::Null),
            }
        }
    }
}

fn eval_unary(op: UnaryOp, value: SqlValue) -> WireResult<SqlValue> {
    match op {
        UnaryOp::Neg => match value {
            SqlValue::Int32(v) => Ok(SqlValue::Int32(-v)),
            SqlValue::Int64(v) => Ok(SqlValue::Int64(-v)),
            SqlValue::Float64(v) => Ok(SqlValue::Float64(-v)),
            SqlValue::Null => Ok(SqlValue::Null),
            other => Err(SqlError::datatype_mismatch(format!(
                "cannot negate {}",
                other.type_name()
            ))),
        },
        UnaryOp::Pos => Ok(value),
        UnaryOp::Not => Ok(match truth_value(&value) {
            Some(b) => SqlValue::Bool(!b),
            None => SqlValue::Null,
        }),
    }
}

fn eval_binary(op: BinOp, left: SqlValue, right: SqlValue) -> WireResult<SqlValue> {
    match op {
        BinOp::And => {
            let l = truth_value(&left);
            let r = truth_value(&right);
            return Ok(match (l, r) {
                (Some(false), _) | (_, Some(false)) if l.is_some() || r.is_some() => {
                    if (l == Some(false)) || (r == Some(false)) {
                        SqlValue::Bool(false)
                    } else {
                        SqlValue::Null
                    }
                }
                (Some(true), Some(true)) => SqlValue::Bool(true),
                _ => SqlValue::Null,
            });
        }
        BinOp::Or => {
            let l = truth_value(&left);
            let r = truth_value(&right);
            return Ok(match (l, r) {
                (Some(true), _) | (_, Some(true)) => SqlValue::Bool(true),
                (Some(false), Some(false)) => SqlValue::Bool(false),
                _ => SqlValue::Null,
            });
        }
        _ => {}
    }
    if left.is_null() || right.is_null() {
        return match op {
            BinOp::NullSafeEq => Ok(SqlValue::Bool(left.is_null() && right.is_null())),
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                Ok(SqlValue::Null)
            }
            _ => Ok(SqlValue::Null),
        };
    }
    let result = match op {
        BinOp::NullSafeEq | BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let ord = compare_values(&left, &right)?;
            let truth = match op {
                BinOp::Eq | BinOp::NullSafeEq => ord == Ordering::Equal,
                BinOp::Ne => ord != Ordering::Equal,
                BinOp::Lt => ord == Ordering::Less,
                BinOp::Le => ord != Ordering::Greater,
                BinOp::Gt => ord == Ordering::Greater,
                BinOp::Ge => ord != Ordering::Less,
                _ => unreachable!(),
            };
            SqlValue::Bool(truth)
        }
        BinOp::Concat => SqlValue::Utf8(format!(
            "{}{}",
            value_text(&left),
            value_text(&right)
        )),
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
            arith(op, left, right)?
        }
        BinOp::And | BinOp::Or => unreachable!(),
    };
    Ok(result)
}

fn arith(op: BinOp, left: SqlValue, right: SqlValue) -> WireResult<SqlValue> {
    let float = matches!(left, SqlValue::Float64(_)) || matches!(right, SqlValue::Float64(_));
    if float {
        let l = numeric_f64(&left)?;
        let r = numeric_f64(&right)?;
        return Ok(match op {
            BinOp::Add => SqlValue::Float64(l + r),
            BinOp::Sub => SqlValue::Float64(l - r),
            BinOp::Mul => SqlValue::Float64(l * r),
            BinOp::Div => {
                if r == 0.0 {
                    return Err(SqlError::division_by_zero());
                }
                SqlValue::Float64(l / r)
            }
            BinOp::Mod => {
                if r == 0.0 {
                    return Err(SqlError::division_by_zero());
                }
                SqlValue::Float64(l % r)
            }
            _ => unreachable!(),
        });
    }
    let l = int_value(&left).ok_or_else(|| {
        SqlError::datatype_mismatch(format!("{} is not numeric", left.type_name()))
    })?;
    let r = int_value(&right).ok_or_else(|| {
        SqlError::datatype_mismatch(format!("{} is not numeric", right.type_name()))
    })?;
    let result = match op {
        BinOp::Add => l.checked_add(r),
        BinOp::Sub => l.checked_sub(r),
        BinOp::Mul => l.checked_mul(r),
        BinOp::Div => {
            if r == 0 {
                return Err(SqlError::division_by_zero());
            }
            l.checked_div(r)
        }
        BinOp::Mod => {
            if r == 0 {
                return Err(SqlError::division_by_zero());
            }
            l.checked_rem(r)
        }
        _ => unreachable!(),
    }
    .ok_or_else(|| SqlError::new("22003", "numeric value out of range"))?;
    Ok(if let Ok(v) = i32::try_from(result) {
        SqlValue::Int32(v)
    } else {
        SqlValue::Int64(result)
    })
}

fn eval_between(value: SqlValue, low: SqlValue, high: SqlValue, negated: bool) -> WireResult<SqlValue> {
    if value.is_null() || low.is_null() || high.is_null() {
        return Ok(SqlValue::Null);
    }
    let ge = matches!(eval_binary(BinOp::Ge, value.clone(), low)?, SqlValue::Bool(true));
    let le = matches!(eval_binary(BinOp::Le, value, high)?, SqlValue::Bool(true));
    Ok(SqlValue::Bool((ge && le) != negated))
}

fn eval_in_list(value: SqlValue, items: &[SqlValue], negated: bool) -> WireResult<SqlValue> {
    if items.is_empty() {
        return Ok(SqlValue::Bool(negated));
    }
    if value.is_null() {
        return Ok(SqlValue::Null);
    }
    let mut saw_null = false;
    for item in items {
        if item.is_null() {
            saw_null = true;
            continue;
        }
        if compare_values(&value, item)? == Ordering::Equal {
            return Ok(SqlValue::Bool(!negated));
        }
    }
    if saw_null {
        Ok(SqlValue::Null)
    } else {
        Ok(SqlValue::Bool(negated))
    }
}

fn eval_like(
    value: SqlValue,
    pattern: SqlValue,
    negated: bool,
    escape: Option<char>,
    case_insensitive: bool,
) -> WireResult<SqlValue> {
    if value.is_null() || pattern.is_null() {
        return Ok(SqlValue::Null);
    }
    let mut value = value_text(&value);
    let mut pattern = value_text(&pattern);
    if case_insensitive {
        value = value.to_lowercase();
        pattern = pattern.to_lowercase();
    }
    let matched = like_match(&value, &pattern, escape.unwrap_or('\\'));
    Ok(SqlValue::Bool(matched != negated))
}

fn like_match(value: &str, pattern: &str, escape: char) -> bool {
    let v: Vec<char> = value.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    // Classic wildcard DP; `%` matches any run, `_` one char.
    let mut dp = vec![false; v.len() + 1];
    dp[0] = true;
    let mut i = 0;
    while i < p.len() {
        let ch = p[i];
        if Some(ch) == Some(escape) && i + 1 < p.len() {
            let literal = p[i + 1];
            let mut next = vec![false; v.len() + 1];
            for j in 0..v.len() {
                if dp[j] && v[j] == literal {
                    next[j + 1] = true;
                }
            }
            dp = next;
            i += 2;
            continue;
        }
        match ch {
            '%' => {
                for j in 1..=v.len() {
                    if dp[j - 1] {
                        dp[j] = true;
                    }
                }
            }
            '_' => {
                let mut next = vec![false; v.len() + 1];
                for j in 0..v.len() {
                    if dp[j] {
                        next[j + 1] = true;
                    }
                }
                dp = next;
            }
            literal => {
                let mut next = vec![false; v.len() + 1];
                for j in 0..v.len() {
                    if dp[j] && v[j] == literal {
                        next[j + 1] = true;
                    }
                }
                dp = next;
            }
        }
        i += 1;
    }
    dp[v.len()]
}

fn eval_scalar_function(name: &str, args: Vec<SqlValue>) -> WireResult<SqlValue> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "coalesce" => Ok(args
            .into_iter()
            .find(|value| !value.is_null())
            .unwrap_or(SqlValue::Null)),
        "nullif" => {
            if args.len() != 2 {
                return Err(SqlError::new("42883", "nullif() expects two arguments"));
            }
            if args[0].is_null() {
                return Ok(SqlValue::Null);
            }
            if !args[1].is_null()
                && compare_values(&args[0], &args[1])? == Ordering::Equal
            {
                Ok(SqlValue::Null)
            } else {
                Ok(args[0].clone())
            }
        }
        "greatest" | "least" => {
            let mut best: Option<SqlValue> = None;
            for value in args {
                if value.is_null() {
                    continue;
                }
                match &best {
                    None => best = Some(value),
                    Some(current) => {
                        let ord = compare_values(&value, current)?;
                        let take = if lower == "greatest" {
                            ord == Ordering::Greater
                        } else {
                            ord == Ordering::Less
                        };
                        if take {
                            best = Some(value);
                        }
                    }
                }
            }
            Ok(best.unwrap_or(SqlValue::Null))
        }
        "lower" | "lcase" => Ok(SqlValue::Utf8(
            args.first()
                .map(value_text)
                .unwrap_or_default()
                .to_lowercase(),
        )),
        "upper" | "ucase" => Ok(SqlValue::Utf8(
            args.first()
                .map(value_text)
                .unwrap_or_default()
                .to_uppercase(),
        )),
        "length" | "char_length" | "character_length" => Ok(match args.first() {
            None | Some(SqlValue::Null) => SqlValue::Null,
            Some(value) => SqlValue::Int32(value_text(value).chars().count() as i32),
        }),
        "octet_length" => Ok(match args.first() {
            None | Some(SqlValue::Null) => SqlValue::Null,
            Some(value) => SqlValue::Int32(value_text(value).len() as i32),
        }),
        "concat" => {
            let mut out = String::new();
            for value in args {
                if value.is_null() {
                    return Ok(SqlValue::Null);
                }
                out.push_str(&value_text(&value));
            }
            Ok(SqlValue::Utf8(out))
        }
        "concat_ws" => {
            let Some(sep) = args.first() else {
                return Err(SqlError::new("42883", "concat_ws() requires arguments"));
            };
            if sep.is_null() {
                return Ok(SqlValue::Null);
            }
            let sep = value_text(sep);
            let parts: Vec<String> = args[1..]
                .iter()
                .filter(|v| !v.is_null())
                .map(value_text)
                .collect();
            Ok(SqlValue::Utf8(parts.join(&sep)))
        }
        "abs" => match args.first() {
            None | Some(SqlValue::Null) => Ok(SqlValue::Null),
            Some(SqlValue::Int32(v)) => Ok(SqlValue::Int32(v.abs())),
            Some(SqlValue::Int64(v)) => Ok(SqlValue::Int64(v.abs())),
            Some(SqlValue::Float64(v)) => Ok(SqlValue::Float64(v.abs())),
            Some(other) => Err(SqlError::datatype_mismatch(format!(
                "abs({}) is not defined",
                other.type_name()
            ))),
        },
        "round" => {
            let Some(value) = args.first() else {
                return Err(SqlError::new("42883", "round() requires arguments"));
            };
            if value.is_null() {
                return Ok(SqlValue::Null);
            }
            let digits = args
                .get(1)
                .and_then(int_value)
                .unwrap_or(0)
                .clamp(-15, 15);
            let factor = 10f64.powi(digits as i32);
            let rounded = (numeric_f64(value)? * factor).round() / factor;
            if digits <= 0 {
                Ok(SqlValue::Int64(rounded.round() as i64))
            } else {
                Ok(SqlValue::Float64(rounded))
            }
        }
        "floor" => match args.first() {
            Some(SqlValue::Null) | None => Ok(SqlValue::Null),
            Some(value) => Ok(SqlValue::Int64(numeric_f64(value)?.floor() as i64)),
        },
        "ceil" | "ceiling" => match args.first() {
            Some(SqlValue::Null) | None => Ok(SqlValue::Null),
            Some(value) => Ok(SqlValue::Int64(numeric_f64(value)?.ceil() as i64)),
        },
        "substring" | "substr" => {
            let Some(value) = args.first() else {
                return Err(SqlError::new("42883", "substring() requires arguments"));
            };
            if value.is_null() {
                return Ok(SqlValue::Null);
            }
            let chars: Vec<char> = value_text(value).chars().collect();
            let start = args.get(1).and_then(int_value).unwrap_or(1);
            let len = args.get(2).and_then(int_value);
            let start = if start > 0 { start as usize - 1 } else { 0 };
            let end = match len {
                Some(n) if n >= 0 => (start + n as usize).min(chars.len()),
                Some(_) => start.min(chars.len()),
                None => chars.len(),
            };
            let start = start.min(chars.len());
            Ok(SqlValue::Utf8(chars[start..end].iter().collect()))
        }
        "now" | "current_timestamp" | "localtimestamp" => {
            Ok(SqlValue::TimestampMs(now_millis()))
        }
        "current_date" => {
            let days = now_millis().div_euclid(86_400_000) as i32;
            Ok(SqlValue::Date32(days))
        }
        "version" => Ok(SqlValue::Utf8("PostgreSQL 17.2 (dendro 0.1)".to_string())),
        "current_schema" | "current_database" => Ok(SqlValue::Utf8("dendro".to_string())),
        "if" | "ifnull" => {
            // MySQL IF(cond, then, else) / IFNULL(a, b)
            if lower == "ifnull" {
                if args.len() != 2 {
                    return Err(SqlError::new("42883", "ifnull() expects two arguments"));
                }
                return Ok(if args[0].is_null() {
                    args[1].clone()
                } else {
                    args[0].clone()
                });
            }
            if args.len() != 3 {
                return Err(SqlError::new("42883", "if() expects three arguments"));
            }
            Ok(if truthy(&args[0]) {
                args[1].clone()
            } else {
                args[2].clone()
            })
        }
        other => Err(SqlError::new(
            "42883",
            format!("function {other}() does not exist"),
        )),
    }
}

fn infer_expr_type(
    expr: &Expr,
    schema: &[ColBinding],
    param_types: &[ColType],
) -> WireResult<ColType> {
    Ok(match expr {
        Expr::Null => ColType::Utf8,
        Expr::Bool(_) => ColType::Bool,
        Expr::Int(value) => {
            if i32::try_from(*value).is_ok() {
                ColType::Int32
            } else {
                ColType::Int64
            }
        }
        Expr::Float(_) => ColType::Float64,
        Expr::Str(_) => ColType::Utf8,
        Expr::Bytes(_) => ColType::Bytes,
        Expr::Default | Expr::Position(_) => ColType::Utf8,
        Expr::Param(index) => param_types.get(*index).copied().unwrap_or(ColType::Utf8),
        Expr::Column { table, name } => {
            let (_, binding) = resolve_column(schema, table.as_deref(), name)?;
            binding.ty
        }
        Expr::Unary { op, expr } => match op {
            UnaryOp::Not => ColType::Bool,
            _ => infer_expr_type(expr, schema, param_types)?,
        },
        Expr::Binary { op, left, right } => match op {
            BinOp::Eq
            | BinOp::Ne
            | BinOp::Lt
            | BinOp::Le
            | BinOp::Gt
            | BinOp::Ge
            | BinOp::NullSafeEq
            | BinOp::And
            | BinOp::Or => ColType::Bool,
            BinOp::Concat => ColType::Utf8,
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                let l = infer_expr_type(left, schema, param_types)?;
                let r = infer_expr_type(right, schema, param_types)?;
                promote_numeric(l, r)
            }
        },
        Expr::IsNull { .. } | Expr::IsTruth { .. } | Expr::Between { .. } | Expr::InList { .. } => {
            ColType::Bool
        }
        Expr::Like { .. } => ColType::Bool,
        Expr::Func { name, args, .. } => match name.to_ascii_lowercase().as_str() {
            "count" | "length" | "char_length" | "character_length" | "octet_length" => {
                ColType::Int64
            }
            "avg" => ColType::Float64,
            "sum" => {
                let ty = args
                    .first()
                    .map(|arg| infer_expr_type(arg, schema, param_types))
                    .transpose()?
                    .unwrap_or(ColType::Int64);
                if matches!(ty, ColType::Float64) {
                    ColType::Float64
                } else {
                    ColType::Int64
                }
            }
            "min" | "max" | "coalesce" | "greatest" | "least" | "ifnull" | "if" => args
                .first()
                .map(|arg| infer_expr_type(arg, schema, param_types))
                .transpose()?
                .unwrap_or(ColType::Utf8),
            "lower" | "upper" | "lcase" | "ucase" | "concat" | "concat_ws" | "substring"
            | "substr" | "version" | "current_schema" | "current_database" => ColType::Utf8,
            "now" | "current_timestamp" | "localtimestamp" => ColType::TimestampMs,
            "current_date" => ColType::Date32,
            "abs" | "round" | "floor" | "ceil" | "ceiling" => args
                .first()
                .map(|arg| infer_expr_type(arg, schema, param_types))
                .transpose()?
                .unwrap_or(ColType::Float64),
            _ => ColType::Utf8,
        },
        Expr::Cast { ty, .. } => value_type_to_coltype(*ty),
        Expr::Case {
            whens, else_expr, ..
        } => {
            let mut ty = ColType::Utf8;
            let mut found = false;
            for (_, then) in whens {
                if !found {
                    ty = infer_expr_type(then, schema, param_types)?;
                    found = true;
                }
            }
            if let Some(else_expr) = else_expr {
                if !found {
                    ty = infer_expr_type(else_expr, schema, param_types)?;
                }
            }
            ty
        }
    })
}

fn promote_numeric(left: ColType, right: ColType) -> ColType {
    use ColType::*;
    if matches!(left, Float64) || matches!(right, Float64) {
        Float64
    } else if matches!(left, Int64) || matches!(right, Int64) {
        Int64
    } else if matches!(left, Int32) || matches!(right, Int32) {
        Int32
    } else {
        Float64
    }
}

fn resolve_column<'a>(
    schema: &'a [ColBinding],
    table: Option<&str>,
    name: &str,
) -> WireResult<(usize, &'a ColBinding)> {
    let mut matches = Vec::new();
    for (index, binding) in schema.iter().enumerate() {
        if !binding.name.eq_ignore_ascii_case(name) {
            continue;
        }
        if let Some(qualifier) = table {
            if !binding
                .table
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(qualifier))
            {
                continue;
            }
        }
        matches.push((index, binding));
    }
    match matches.len() {
        0 => Err(SqlError::undefined_column(format!(
            "column \"{name}\" does not exist"
        ))),
        1 => Ok(matches.remove(0)),
        _ => Err(SqlError::new(
            "42702",
            format!("column reference \"{name}\" is ambiguous"),
        )),
    }
}

fn default_column_name(expr: &Expr, schema: &[ColBinding]) -> String {
    match expr {
        Expr::Column { table, name } => resolve_column(schema, table.as_deref(), name)
            .map(|(_, binding)| binding.name.clone())
            .unwrap_or_else(|_| name.clone()),
        Expr::Func { name, .. } => name.clone(),
        _ => "?column?".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Value helpers / casts / constraints
// ---------------------------------------------------------------------------

fn value_type_to_coltype(ty: ValueType) -> ColType {
    match ty {
        ValueType::Bool => ColType::Bool,
        ValueType::Int32 => ColType::Int32,
        ValueType::Int64 => ColType::Int64,
        ValueType::Float64 => ColType::Float64,
        ValueType::Text => ColType::Utf8,
        ValueType::Bytes => ColType::Bytes,
        ValueType::Date => ColType::Date32,
        ValueType::Timestamp => ColType::TimestampMs,
    }
}

fn coerce_value(value: SqlValue, ty: ColType, column: &str) -> WireResult<SqlValue> {
    if value.is_null() {
        return Ok(SqlValue::Null);
    }
    let result = match ty {
        ColType::Bool => match value {
            SqlValue::Bool(v) => SqlValue::Bool(v),
            SqlValue::Int32(v) => SqlValue::Bool(v != 0),
            SqlValue::Int64(v) => SqlValue::Bool(v != 0),
            SqlValue::Utf8(s) => match s.to_ascii_lowercase().as_str() {
                "t" | "true" | "1" | "yes" | "on" => SqlValue::Bool(true),
                "f" | "false" | "0" | "no" | "off" => SqlValue::Bool(false),
                _ => return Err(SqlError::invalid_text(format!("invalid input syntax for type boolean: \"{s}\""))),
            },
            other => return Err(SqlError::datatype_mismatch(format!("cannot coerce {} to boolean", other.type_name()))),
        },
        ColType::Int32 => match value {
            SqlValue::Int32(v) => SqlValue::Int32(v),
            SqlValue::Int64(v) => SqlValue::Int32(v.try_into().map_err(|_| SqlError::new("22003", "integer out of range"))?),
            SqlValue::Bool(v) => SqlValue::Int32(v as i32),
            SqlValue::Float64(v) => SqlValue::Int32(v.round() as i32),
            SqlValue::Utf8(s) => SqlValue::Int32(
                s.trim()
                    .parse::<i32>()
                    .map_err(|_| SqlError::invalid_text(format!("invalid input syntax for type integer: \"{s}\"")))?,
            ),
            other => return Err(SqlError::datatype_mismatch(format!("cannot coerce {} to integer", other.type_name()))),
        },
        ColType::Int64 => match value {
            SqlValue::Int32(v) => SqlValue::Int64(v as i64),
            SqlValue::Int64(v) => SqlValue::Int64(v),
            SqlValue::Bool(v) => SqlValue::Int64(v as i64),
            SqlValue::Float64(v) => SqlValue::Int64(v.round() as i64),
            SqlValue::Utf8(s) => SqlValue::Int64(
                s.trim()
                    .parse::<i64>()
                    .map_err(|_| SqlError::invalid_text(format!("invalid input syntax for type bigint: \"{s}\"")))?,
            ),
            other => return Err(SqlError::datatype_mismatch(format!("cannot coerce {} to bigint", other.type_name()))),
        },
        ColType::Float64 => SqlValue::Float64(numeric_f64(&value).map_err(|_| {
            SqlError::datatype_mismatch(format!("cannot coerce {} to double precision", value.type_name()))
        })?),
        ColType::Utf8 => match value {
            SqlValue::Utf8(_) => value,
            SqlValue::Bytes(bytes) => SqlValue::Utf8(String::from_utf8_lossy(&bytes).into_owned()),
            other => SqlValue::Utf8(value_text(&other)),
        },
        ColType::Bytes => match value {
            SqlValue::Bytes(_) => value,
            SqlValue::Utf8(s) => SqlValue::Bytes(s.into_bytes()),
            other => SqlValue::Bytes(value_text(&other).into_bytes()),
        },
        ColType::Date32 => match value {
            SqlValue::Date32(d) => SqlValue::Date32(d),
            SqlValue::TimestampMs(ms) => SqlValue::Date32(ms.div_euclid(86_400_000) as i32),
            SqlValue::Utf8(s) => SqlValue::Date32(parse_date(&s)?),
            other => return Err(SqlError::datatype_mismatch(format!("cannot coerce {} to date", other.type_name()))),
        },
        ColType::TimestampMs => match value {
            SqlValue::TimestampMs(ms) => SqlValue::TimestampMs(ms),
            SqlValue::Date32(d) => SqlValue::TimestampMs(d as i64 * 86_400_000),
            SqlValue::Utf8(s) => SqlValue::TimestampMs(parse_timestamp(&s)?),
            other => return Err(SqlError::datatype_mismatch(format!("cannot coerce {} to timestamp", other.type_name()))),
        },
    };
    let _ = column;
    Ok(result)
}

fn normalize_value(value: &SqlValue, ty: ColType) -> SqlValue {
    if value.is_null() {
        return SqlValue::Null;
    }
    // Avoid turning a correct value into an error at projection time: only
    // coerce when the value kind disagrees with the inferred output OID.
    let matches = match ty {
        ColType::Bool => matches!(value, SqlValue::Bool(_)),
        ColType::Int32 => matches!(value, SqlValue::Int32(_)),
        ColType::Int64 => matches!(value, SqlValue::Int64(_)),
        ColType::Float64 => matches!(value, SqlValue::Float64(_)),
        ColType::Utf8 => matches!(value, SqlValue::Utf8(_)),
        ColType::Bytes => matches!(value, SqlValue::Bytes(_)),
        ColType::Date32 => matches!(value, SqlValue::Date32(_)),
        ColType::TimestampMs => matches!(value, SqlValue::TimestampMs(_)),
    };
    if matches {
        value.clone()
    } else {
        coerce_value(value.clone(), ty, "").unwrap_or_else(|_| value.clone())
    }
}

fn cast_value(value: SqlValue, ty: ValueType) -> WireResult<SqlValue> {
    if value.is_null() {
        return Ok(SqlValue::Null);
    }
    match ty {
        ValueType::Bool => coerce_target(&value, ColType::Bool, "boolean"),
        ValueType::Int32 => coerce_target(&value, ColType::Int32, "integer"),
        ValueType::Int64 => coerce_target(&value, ColType::Int64, "bigint"),
        ValueType::Float64 => coerce_target(&value, ColType::Float64, "double precision"),
        ValueType::Text => Ok(SqlValue::Utf8(value_text(&value))),
        ValueType::Bytes => coerce_target(&value, ColType::Bytes, "bytea"),
        ValueType::Date => coerce_target(&value, ColType::Date32, "date"),
        ValueType::Timestamp => coerce_target(&value, ColType::TimestampMs, "timestamp"),
    }
}

fn coerce_target(value: &SqlValue, ty: ColType, label: &str) -> WireResult<SqlValue> {
    // Basic cast path reuses table coercion semantics; text parse failures are
    // converted to invalid_text with the target spelling.
    let converted = cast_value_inner(value, ty).map_err(|_| {
        SqlError::invalid_text(format!("invalid input syntax for type {label}: \"{}\"", value_text(value)))
    })?;
    Ok(converted)
}

fn cast_value_inner(value: &SqlValue, ty: ColType) -> WireResult<SqlValue> {
    let result = match ty {
        ColType::Bool => match value {
            SqlValue::Bool(v) => SqlValue::Bool(*v),
            SqlValue::Int32(v) => SqlValue::Bool(*v != 0),
            SqlValue::Int64(v) => SqlValue::Bool(*v != 0),
            SqlValue::Utf8(s) => match s.to_ascii_lowercase().as_str() {
                "t" | "true" | "1" | "yes" | "on" => SqlValue::Bool(true),
                "f" | "false" | "0" | "no" | "off" => SqlValue::Bool(false),
                _ => return Err(SqlError::invalid_text("bad bool")),
            },
            _ => return Err(SqlError::datatype_mismatch("bad cast")),
        },
        ColType::Int32 => match value {
            SqlValue::Int32(v) => SqlValue::Int32(*v),
            SqlValue::Int64(v) => SqlValue::Int32(
                i32::try_from(*v).map_err(|_| SqlError::new("22003", "out of range"))?,
            ),
            SqlValue::Bool(v) => SqlValue::Int32(*v as i32),
            SqlValue::Float64(v) => SqlValue::Int32(v.round() as i32),
            SqlValue::Utf8(s) => SqlValue::Int32(
                s.trim()
                    .parse()
                    .map_err(|_| SqlError::invalid_text("bad int"))?,
            ),
            _ => return Err(SqlError::datatype_mismatch("bad cast")),
        },
        ColType::Int64 => match value {
            SqlValue::Int32(v) => SqlValue::Int64(*v as i64),
            SqlValue::Int64(v) => SqlValue::Int64(*v),
            SqlValue::Bool(v) => SqlValue::Int64(*v as i64),
            SqlValue::Float64(v) => SqlValue::Int64(v.round() as i64),
            SqlValue::Utf8(s) => SqlValue::Int64(
                s.trim()
                    .parse()
                    .map_err(|_| SqlError::invalid_text("bad bigint"))?,
            ),
            _ => return Err(SqlError::datatype_mismatch("bad cast")),
        },
        ColType::Float64 => SqlValue::Float64(numeric_f64(value)?),
        ColType::Utf8 => SqlValue::Utf8(value_text(value)),
        ColType::Bytes => match value {
            SqlValue::Bytes(b) => SqlValue::Bytes(b.clone()),
            SqlValue::Utf8(s) => SqlValue::Bytes(s.as_bytes().to_vec()),
            other => SqlValue::Bytes(value_text(other).into_bytes()),
        },
        ColType::Date32 => match value {
            SqlValue::Date32(d) => SqlValue::Date32(*d),
            SqlValue::TimestampMs(ms) => SqlValue::Date32(ms.div_euclid(86_400_000) as i32),
            SqlValue::Utf8(s) => SqlValue::Date32(parse_date(s)?),
            _ => return Err(SqlError::datatype_mismatch("bad cast")),
        },
        ColType::TimestampMs => match value {
            SqlValue::TimestampMs(ms) => SqlValue::TimestampMs(*ms),
            SqlValue::Date32(d) => SqlValue::TimestampMs(*d as i64 * 86_400_000),
            SqlValue::Utf8(s) => SqlValue::TimestampMs(parse_timestamp(s)?),
            _ => return Err(SqlError::datatype_mismatch("bad cast")),
        },
    };
    Ok(result)
}

fn parse_date(input: &str) -> WireResult<i32> {
    let s = input.trim();
    let mut parts = s.split('-');
    let y: i64 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| SqlError::invalid_text(format!("invalid date: {input}")))?;
    let m: u32 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| SqlError::invalid_text(format!("invalid date: {input}")))?;
    let d: u32 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| SqlError::invalid_text(format!("invalid date: {input}")))?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(SqlError::invalid_text(format!("invalid date: {input}")));
    }
    Ok(days_from_civil(y, m, d) as i32)
}

fn parse_timestamp(input: &str) -> WireResult<i64> {
    let s = input.trim();
    let (date_part, time_part) = match s.find(['T', ' ']) {
        Some(idx) => (&s[..idx], &s[idx + 1..]),
        None => (s, "00:00:00"),
    };
    let days = parse_date(date_part)? as i64;
    let mut time = time_part.trim();
    let mut millis = 0i64;
    if let Some((base, frac)) = time.split_once('.') {
        time = base;
        let frac = &frac[..frac.len().min(3)];
        millis = frac.parse::<i64>().unwrap_or(0) * 10i64.pow(3 - frac.len() as u32);
    }
    let mut parts = time.split(':');
    let hh: i64 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| SqlError::invalid_text(format!("invalid timestamp: {input}")))?;
    let mm: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| SqlError::invalid_text(format!("invalid timestamp: {input}")))?;
    let ss: i64 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| SqlError::invalid_text(format!("invalid timestamp: {input}")))?;
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=59).contains(&ss) {
        return Err(SqlError::invalid_text(format!("invalid timestamp: {input}")));
    }
    Ok(days * 86_400_000 + (hh * 3600 + mm * 60 + ss) * 1000 + millis)
}

fn value_text(value: &SqlValue) -> String {
    match value {
        SqlValue::Bytes(bytes) => format!(
            "\\x{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        other => to_text(other.clone()),
    }
}

fn truth_value(value: &SqlValue) -> Option<bool> {
    match value {
        SqlValue::Null => None,
        SqlValue::Bool(v) => Some(*v),
        SqlValue::Int32(v) => Some(*v != 0),
        SqlValue::Int64(v) => Some(*v != 0),
        SqlValue::Utf8(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" | "on" => Some(true),
            "false" | "f" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => Some(true),
    }
}

fn truthy(value: &SqlValue) -> bool {
    matches!(truth_value(value), Some(true))
}

fn int_value(value: &SqlValue) -> Option<i64> {
    match value {
        SqlValue::Int32(v) => Some(*v as i64),
        SqlValue::Int64(v) => Some(*v),
        SqlValue::Bool(v) => Some(*v as i64),
        _ => None,
    }
}

fn numeric_f64(value: &SqlValue) -> WireResult<f64> {
    match value {
        SqlValue::Int32(v) => Ok(*v as f64),
        SqlValue::Int64(v) => Ok(*v as f64),
        SqlValue::Float64(v) => Ok(*v),
        SqlValue::Bool(v) => Ok(*v as i32 as f64),
        SqlValue::Utf8(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| SqlError::invalid_text(format!("invalid numeric value: {s}"))),
        other => Err(SqlError::datatype_mismatch(format!(
            "{} is not numeric",
            other.type_name()
        ))),
    }
}

fn compare_values(left: &SqlValue, right: &SqlValue) -> WireResult<Ordering> {
    let ord = match (left, right) {
        (SqlValue::Int32(a), SqlValue::Int32(b)) => a.cmp(b),
        (SqlValue::Int32(a), SqlValue::Int64(b)) => (*a as i64).cmp(b),
        (SqlValue::Int64(a), SqlValue::Int32(b)) => a.cmp(&(*b as i64)),
        (SqlValue::Int64(a), SqlValue::Int64(b)) => a.cmp(b),
        (
            SqlValue::Int32(_) | SqlValue::Int64(_),
            SqlValue::Float64(b),
        ) => numeric_f64(left)?.partial_cmp(b).unwrap_or(Ordering::Equal),
        (
            SqlValue::Float64(a),
            SqlValue::Int32(_) | SqlValue::Int64(_),
        ) => a.partial_cmp(&numeric_f64(right)?).unwrap_or(Ordering::Equal),
        (SqlValue::Float64(a), SqlValue::Float64(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
        (SqlValue::Bool(a), SqlValue::Bool(b)) => a.cmp(b),
        (SqlValue::Utf8(a), SqlValue::Utf8(b)) => a.cmp(b),
        (SqlValue::Bytes(a), SqlValue::Bytes(b)) => a.cmp(b),
        (SqlValue::Date32(a), SqlValue::Date32(b)) => a.cmp(b),
        (SqlValue::TimestampMs(a), SqlValue::TimestampMs(b)) => a.cmp(b),
        (SqlValue::Date32(a), SqlValue::TimestampMs(b)) => {
            (*a as i64 * 86_400_000).cmp(b)
        }
        (SqlValue::TimestampMs(a), SqlValue::Date32(b)) => {
            a.cmp(&(*b as i64 * 86_400_000))
        }
        (SqlValue::Bool(a), SqlValue::Int32(b)) => (*a as i32).cmp(b),
        (SqlValue::Int32(a), SqlValue::Bool(b)) => a.cmp(&(*b as i32)),
        (SqlValue::Bool(a), SqlValue::Int64(b)) => (*a as i64).cmp(b),
        (SqlValue::Int64(a), SqlValue::Bool(b)) => a.cmp(&(*b as i64)),
        (SqlValue::Utf8(_), _) | (_, SqlValue::Utf8(_)) => value_text(left).cmp(&value_text(right)),
        _ => {
            return Err(SqlError::datatype_mismatch(format!(
                "cannot compare {} and {}",
                left.type_name(),
                right.type_name()
            )))
        }
    };
    Ok(ord)
}

fn compare_for_sort(a: &SqlValue, b: &SqlValue, nulls_first: bool) -> Ordering {
    match (a.is_null(), b.is_null()) {
        (true, true) => Ordering::Equal,
        (true, false) => {
            if nulls_first {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (false, true) => {
            if nulls_first {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (false, false) => compare_values(a, b).unwrap_or(Ordering::Equal),
    }
}

fn non_negative_usize(value: &SqlValue, what: &str) -> WireResult<usize> {
    match int_value(value) {
        Some(v) if v >= 0 => usize::try_from(v)
            .map_err(|_| SqlError::new("22003", format!("{what} out of range"))),
        _ => Err(SqlError::invalid_text(format!(
            "invalid {what} value: {}",
            value_text(value)
        ))),
    }
}

fn row_key(row: &[SqlValue]) -> String {
    let mut out = String::new();
    for value in row {
        out.push_str(&value_key(value));
        out.push('\u{1f}');
    }
    out
}

fn value_key(value: &SqlValue) -> String {
    match value {
        SqlValue::Null => "N".to_string(),
        SqlValue::Bool(v) => format!("B:{v}"),
        SqlValue::Int32(v) => format!("I:{v}"),
        SqlValue::Int64(v) => format!("I:{v}"),
        SqlValue::Float64(v) => format!("F:{:x}", v.to_bits()),
        SqlValue::Utf8(s) => format!("S:{s}"),
        SqlValue::Bytes(b) => format!("Y:{b:?}"),
        SqlValue::Date32(d) => format!("D:{d}"),
        SqlValue::TimestampMs(ms) => format!("T:{ms}"),
    }
}

fn find_column_def(columns: &[Column], name: &str) -> WireResult<usize> {
    columns
        .iter()
        .position(|col| col.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            SqlError::undefined_column(format!("column \"{name}\" does not exist"))
        })
}

fn validate_table(table: &Table, rows: &[Vec<SqlValue>]) -> WireResult<()> {
    for key in &table.primary_key {
        validate_unique(table, rows, std::slice::from_ref(key))?;
    }
    for key in &table.unique_keys {
        validate_unique(table, rows, key)?;
    }
    Ok(())
}

fn validate_unique(table: &Table, rows: &[Vec<SqlValue>], columns: &[usize]) -> WireResult<()> {
    let mut seen = HashSet::new();
    for row in rows {
        let mut key = String::new();
        let mut has_null = false;
        for &index in columns {
            let value = &row[index];
            if value.is_null() {
                has_null = true;
                break;
            }
            key.push_str(&value_key(value));
            key.push('\u{1f}');
        }
        if has_null {
            continue;
        }
        if !seen.insert(key) {
            let names: Vec<&str> = columns
                .iter()
                .map(|&index| table.columns[index].name.as_str())
                .collect();
            return Err(SqlError::duplicate_key(format!(
                "duplicate key value violates unique constraint ({})",
                names.join(", ")
            )));
        }
    }
    Ok(())
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// Keep helper used in tests / future type display without dead-code noise.
impl GatewaySession {
    pub fn current_user(&self) -> &str {
        &self.user
    }
}
