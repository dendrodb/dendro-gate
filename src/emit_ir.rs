//! Reference IR → SQL emitter for the stage-1 SQL e2e reconstructibility gate.
//!
//! It renders the IR produced by `lowering::{pg,my,sqlite}` back to canonical
//! SQL for the same dialect.  Comments are rendered from `std.comment`
//! wrappers; no original SQL text is stored or replayed.

use dendro_ir::{Attr, Module, Operation, Type, ValueDef, ValueId};

use dendro_ir::channel::Dialect;

fn op_of<'a>(module: &'a Module, value: ValueId) -> Result<&'a Operation, String> {
    let def = module
        .values
        .get(value.0 as usize)
        .ok_or_else(|| format!("value %{} out of range", value.0))?
        .def;
    match def {
        ValueDef::Op { op, .. } => module
            .ops
            .get(op.0 as usize)
            .ok_or_else(|| format!("op {} out of range", op.0)),
        ValueDef::BlockArg { .. } => Err(format!("value %{} is a block argument", value.0)),
    }
}

fn attr_str<'a>(op: &'a Operation, key: &str) -> Option<&'a str> {
    match op.attrs.get(key) {
        Some(Attr::Str(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn attr_bool(op: &Operation, key: &str) -> Option<bool> {
    match op.attrs.get(key) {
        Some(Attr::Bool(value)) => Some(*value),
        _ => None,
    }
}

fn attr_int(op: &Operation, key: &str) -> Option<i64> {
    match op.attrs.get(key) {
        Some(Attr::Int(value)) => Some(*value),
        _ => None,
    }
}

fn is_query_type(ty: &Type) -> bool {
    matches!(ty, Type::Rel(_) | Type::Table(_)) || matches!(ty, Type::Other(name) if name == "plan")
}

fn is_simple_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_keyword_word(name: &str, dialect: Dialect) -> bool {
    let lower = name.to_ascii_lowercase();
    match dialect {
        Dialect::Pg => dendro_parse::dialect::pg::keywords_gen::KEYWORDS
            .iter()
            .any(|(word, _, _, _)| *word == lower),
        Dialect::Sqlite => dendro_parse::dialect::slt::keywords_gen::KEYWORDS
            .iter()
            .any(|(word, _)| *word == lower),
        Dialect::Mysql => dendro_parse::dialect::my::lexer::is_keyword_word(&lower),
        Dialect::Duckdb => dendro_parse::duckdb_dialect::is_keyword_word(&lower),
    }
}

fn ident(name: &str, dialect: Dialect) -> String {
    let needs_quote = !is_simple_ident(name)
        || is_keyword_word(name, dialect)
        || (matches!(dialect, Dialect::Pg | Dialect::Mysql) && name.chars().any(|c| c.is_ascii_uppercase()));
    if !needs_quote {
        return name.to_string();
    }
    match dialect {
        Dialect::Mysql => format!("`{}`", name.replace('`', "``")),
        _ => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

fn string_literal(value: &str, dialect: Dialect) -> String {
    match dialect {
        Dialect::Mysql => {
            let mut out = String::with_capacity(value.len() + 2);
            out.push('\'');
            for ch in value.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '\'' => out.push_str("''"),
                    other => out.push(other),
                }
            }
            out.push('\'');
            out
        }
        _ => format!("'{}'", value.replace('\'', "''")),
    }
}

fn is_comment_op(name: &str) -> bool {
    matches!(name, "std.comment" | "mysql.optimizer_hint")
}

fn apply_comment(inner: &str, comment: &Operation) -> Result<String, String> {
    let text = attr_str(comment, "text")
        .ok_or_else(|| "std.comment missing text".to_string())?;
    let kind = attr_str(comment, "kind").unwrap_or("block");
    let placement = attr_str(comment, "placement").unwrap_or("before");
    let line = matches!(kind, "line_dash" | "line_hash");
    match placement {
        "before" => {
            if line {
                Ok(format!("{text}\n{inner}"))
            } else {
                Ok(format!("{text} {inner}"))
            }
        }
        "after" => {
            if line {
                Ok(format!("{inner} {text}\n"))
            } else {
                Ok(format!("{inner} {text}"))
            }
        }
        other => Err(format!("std.comment invalid placement `{other}`")),
    }
}

/// Render a value as SQL (query or scalar expression).
pub fn render_value(module: &Module, value: ValueId, dialect: Dialect) -> Result<String, String> {
    let ty = module.value_type(value);
    if is_query_type(ty) {
        render_query(module, value, dialect)
    } else {
        render_expr(module, value, dialect)
    }
}

fn render_expr(module: &Module, value: ValueId, dialect: Dialect) -> Result<String, String> {
    let op = op_of(module, value)?;
    match op.name.as_str() {
        name if is_comment_op(name) => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            apply_comment(&inner, op)
        }
        "std.field" => {
            let mut parts = Vec::new();
            let len = attr_int(op, "part_len").unwrap_or(0);
            for index in 0..len {
                if let Some(part) = attr_str(op, &format!("part.{index}.value")) {
                    parts.push(ident(part, dialect));
                }
            }
            if parts.is_empty() {
                let name = attr_str(op, "name")
                    .ok_or_else(|| "std.field missing name".to_string())?;
                parts.push(ident(name, dialect));
            }
            Ok(parts.join("."))
        }
        "std.literal" => {
            let kind = attr_str(op, "kind").unwrap_or("string");
            let value = attr_str(op, "value").unwrap_or("");
            match kind {
                "int" | "integer" | "float" | "number" | "decimal" => Ok(value.to_string()),
                "text" | "string" => Ok(string_literal(value, dialect)),
                "null" => Ok("NULL".to_string()),
                "bool" | "boolean" => Ok(if value.eq_ignore_ascii_case("true") {
                    "TRUE".to_string()
                } else {
                    "FALSE".to_string()
                }),
                other => Err(format!("std.literal unsupported kind `{other}`")),
            }
        }
        "std.bool_literal" => Ok(if attr_bool(op, "value").unwrap_or(false) {
            "TRUE".to_string()
        } else {
            "FALSE".to_string()
        }),
        "std.arith" | "std.compare" | "std.logic" => {
            let lhs = render_expr(module, op.operands[0], dialect)?;
            let rhs = render_expr(module, op.operands[1], dialect)?;
            let operator = attr_str(op, "op").ok_or_else(|| format!("{} missing op", op.name))?;
            Ok(format!("({lhs} {operator} {rhs})"))
        }
        "std.concat" => {
            let lhs = render_expr(module, op.operands[0], dialect)?;
            let rhs = render_expr(module, op.operands[1], dialect)?;
            Ok(format!("({lhs} || {rhs})"))
        }
        "std.not" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            Ok(format!("NOT ({inner})"))
        }
        "std.neg" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            Ok(format!("(-{inner})"))
        }
        "std.pos" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            Ok(format!("(+{inner})"))
        }
        "std.is_null" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            let negated = attr_bool(op, "negated").unwrap_or(false);
            Ok(format!(
                "({inner} IS {}NULL)",
                if negated { "NOT " } else { "" }
            ))
        }
        "std.in_list" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            let negated = attr_bool(op, "negated").unwrap_or(false);
            let items: Result<Vec<_>, String> = op.operands[1..]
                .iter()
                .map(|value| render_expr(module, *value, dialect))
                .collect();
            Ok(format!(
                "({inner} {}IN ({}))",
                if negated { "NOT " } else { "" },
                items?.join(", ")
            ))
        }
        "std.between" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            let low = render_expr(module, op.operands[1], dialect)?;
            let high = render_expr(module, op.operands[2], dialect)?;
            let negated = attr_bool(op, "negated").unwrap_or(false);
            Ok(format!(
                "({inner} {}BETWEEN {low} AND {high})",
                if negated { "NOT " } else { "" }
            ))
        }
        "std.like" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            let pattern = render_expr(module, op.operands[1], dialect)?;
            let negated = attr_bool(op, "negated").unwrap_or(false);
            let mut out = format!(
                "({inner} {}LIKE {pattern}",
                if negated { "NOT " } else { "" }
            );
            if let Some(escape) = attr_str(op, "escape") {
                out.push_str(&format!(" ESCAPE {}", string_literal(escape, dialect)));
            }
            out.push(')');
            Ok(out)
        }
        "std.function" => {
            let name = attr_str(op, "name")
                .or_else(|| attr_str(op, "name.0.value"))
                .ok_or_else(|| "std.function missing name".to_string())?;
            let wildcard = attr_str(op, "args.0.kind") == Some("wildcard");
            if wildcard {
                return Ok(format!("{name}(*)"));
            }
            let distinct = if attr_str(op, "duplicate_treatment") == Some("distinct") {
                "DISTINCT "
            } else {
                ""
            };
            let args: Result<Vec<_>, String> = op
                .operands
                .iter()
                .map(|value| render_expr(module, *value, dialect))
                .collect();
            let args = args?;
            if dialect == Dialect::Mysql
                && name.eq_ignore_ascii_case("CONVERT")
                && args.len() == 2
                && op
                    .operands
                    .get(1)
                    .and_then(|value| op_of(module, *value).ok())
                    .is_some_and(|second| {
                        second.name == "std.literal"
                            && attr_str(second, "kind").is_some_and(|k| k == "text" || k == "string")
                    })
            {
                // `CONVERT(expr USING charset)` parses as a two-argument
                // function whose second argument is the charset text.
                let charset = op
                    .operands
                    .get(1)
                    .and_then(|value| op_of(module, *value).ok())
                    .and_then(|second| attr_str(second, "value"))
                    .unwrap_or_default();
                return Ok(format!("CONVERT({} USING {})", args[0], ident(charset, dialect)));
            }
            Ok(format!("{name}({distinct}{})", args.join(", ")))
        }
        "std.case" => {
            let has_operand = attr_bool(op, "operand").unwrap_or(false);
            let when_count = attr_int(op, "when_count").unwrap_or(0) as usize;
            let has_else = attr_bool(op, "has_else").unwrap_or(false);
            let mut index = 0usize;
            let mut out = String::from("CASE");
            if has_operand {
                out.push(' ');
                out.push_str(&render_expr(module, op.operands[index], dialect)?);
                index += 1;
            }
            for _ in 0..when_count {
                let when = render_expr(module, op.operands[index], dialect)?;
                let then = render_expr(module, op.operands[index + 1], dialect)?;
                index += 2;
                out.push_str(&format!(" WHEN {when} THEN {then}"));
            }
            if has_else {
                out.push_str(&format!(
                    " ELSE {}",
                    render_expr(module, op.operands[index], dialect)?
                ));
            }
            out.push_str(" END");
            Ok(out)
        }
        "std.cast" => {
            let inner = render_expr(module, op.operands[0], dialect)?;
            let target = attr_str(op, "target_type")
                .or_else(|| attr_str(op, "data_type"))
                .ok_or_else(|| "std.cast missing target_type".to_string())?;
            Ok(format!("CAST({inner} AS {target})"))
        }
        other => Err(format!("emit: unsupported expression op `{other}`")),
    }
}

struct Parts {
    items: Option<Vec<String>>,
    wildcard: bool,
    distinct: bool,
    distinct_on: Vec<String>,
    from: Option<String>,
    filters: Vec<(bool, ValueId)>,
    group_by: Vec<String>,
    has_aggregate: bool,
    order: Vec<(String, bool)>,
    limit: Option<i64>,
    offset: Option<i64>,
    setop: Option<(String, String, String, bool)>,
    upsert: Option<String>,
}

impl Parts {
    fn new() -> Self {
        Self {
            items: None,
            wildcard: false,
            distinct: false,
            distinct_on: Vec::new(),
            from: None,
            filters: Vec::new(),
            group_by: Vec::new(),
            has_aggregate: false,
            order: Vec::new(),
            limit: None,
            offset: None,
            setop: None,
            upsert: None,
        }
    }
}

fn render_query(module: &Module, root: ValueId, dialect: Dialect) -> Result<String, String> {
    render_query_impl(module, root, dialect, true)
}

fn render_query_impl(
    module: &Module,
    root: ValueId,
    dialect: Dialect,
    apply_ctes: bool,
) -> Result<String, String> {
    let op = op_of(module, root)?;
    if is_comment_op(&op.name) {
        let inner = render_query_impl(module, op.operands[0], dialect, apply_ctes)?;
        return apply_comment(&inner, op);
    }
    let mut parts = Parts::new();
    let mut current = root;
    loop {
        let op = op_of(module, current)?;
        if is_comment_op(&op.name) {
            let inner = op.operands.first().copied().ok_or_else(|| {
                "emit: comment wrapper in relation chain has no input".to_string()
            })?;
            let inner_op = op_of(module, inner)?;
            if matches!(
                inner_op.name.as_str(),
                "std.scan" | "std.join" | "std.values" | "std.cte"
            ) || is_comment_op(&inner_op.name)
            {
                parts.from = render_from(module, current, dialect)?;
                break;
            }
            return Err("emit: comment wrapper in relation-chain middle not supported".to_string());
        }
        match op.name.as_str() {
            "std.limit" => {
                if parts.limit.is_none() {
                    parts.limit = attr_int(op, "limit");
                    parts.offset = attr_int(op, "offset");
                    if parts.offset == Some(0) {
                        parts.offset = None;
                    }
                }
                current = op.operands[0];
            }
            "std.sort" => {
                for (index, key) in op.operands.iter().skip(1).enumerate() {
                    let asc = attr_bool(op, &format!("sort_keys.{index}.asc")).unwrap_or(true);
                    parts.order.push((render_expr(module, *key, dialect)?, asc));
                }
                current = op.operands[0];
            }
            "std.distinct" => {
                parts.distinct = true;
                current = op.operands[0];
            }
            "std.project" => {
                let wildcard = attr_bool(op, "wildcard").unwrap_or(false);
                let mut items = Vec::new();
                for (index, expr) in op.operands.iter().skip(1).enumerate() {
                    let rendered = render_expr(module, *expr, dialect)?;
                    if let Some(name) = attr_str(op, &format!("names.{index}")) {
                        // Expression-derived names (e.g. `a AND b`) are computed
                        // by the lowering from the re-parsed AST; adding an
                        // explicit alias would change their case/spelling.
                        let norm = |text: &str| -> String {
                            text.chars()
                                .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')')
                                .collect()
                        };
                        let mut candidate = rendered.as_str();
                        if candidate.starts_with('(') && candidate.ends_with(')') {
                            candidate = &candidate[1..candidate.len() - 1];
                        }
                        let truncated_default = name.chars().count() == 40
                            && candidate.chars().take(40).collect::<String>() == name;
                        if norm(&rendered) == norm(name) || truncated_default {
                            items.push(rendered);
                        } else {
                            items.push(format!("{rendered} AS {}", ident(name, dialect)));
                        }
                    } else {
                        items.push(rendered);
                    }
                }
                parts.items = Some(items);
                parts.wildcard = wildcard;
                current = op.operands[0];
            }
            "std.filter" => {
                parts.filters.push((parts.has_aggregate, op.operands[1]));
                current = op.operands[0];
            }
            "std.aggregate" => {
                parts.has_aggregate = true;
                let keys_len = attr_int(op, "keys_len").unwrap_or(0).max(0) as usize;
                for key in op.operands.iter().skip(1).take(keys_len) {
                    parts.group_by.push(render_expr(module, *key, dialect)?);
                }
                current = op.operands[0];
            }
            "pg.distinct_on" => {
                for key in op.operands.iter().skip(1) {
                    parts.distinct_on.push(render_expr(module, *key, dialect)?);
                }
                current = op.operands[0];
            }
            "std.setop" => {
                let left = render_query_impl(module, op.operands[0], dialect, false)?;
                let right = render_query_impl(module, op.operands[1], dialect, false)?;
                let kind = attr_str(op, "kind").unwrap_or("union").to_string();
                let all = attr_bool(op, "all").unwrap_or(false);
                parts.setop = Some((left, right, kind, all));
                break;
            }
            "mysql.on_duplicate_key_update" => {
                parts.upsert = Some(render_mysql_upsert(module, op, dialect)?);
                break;
            }
            "std.scan" | "std.join" | "std.values" => {
                parts.from = render_from(module, current, dialect)?;
                break;
            }
            "std.cte" => {
                return Err("emit: std.cte must be emitted from its region/block".to_string());
            }
            other => return Err(format!("emit: unsupported relation op `{other}`")),
        }
    }
    let sql_body = render_parts(module, &parts, dialect)?;
    if !apply_ctes {
        return Ok(sql_body);
    }
    // Prefix CTE definitions from the enclosing block (with CTEs are emitted as
    // region-bearing std.cte ops before the outer query).  Set-operation
    // operands are rendered with apply_ctes=false so a top-level WITH is
    // emitted exactly once.
    let ctes = collect_ctes(module, root, dialect)?;
    if ctes.is_empty() {
        Ok(sql_body)
    } else {
        Ok(format!("WITH {} {}", ctes.join(", "), sql_body))
    }
}

fn render_parts(module: &Module, parts: &Parts, dialect: Dialect) -> Result<String, String> {
    if let Some(sql) = &parts.upsert {
        return Ok(sql.clone());
    }
    if let Some((left, right, kind, all)) = &parts.setop {
        let op_sql = match kind.as_str() {
            "union" => "UNION",
            "except" => "EXCEPT",
            "intersect" => "INTERSECT",
            other => return Err(format!("emit: unsupported setop kind `{other}`")),
        };
        let mut out = format!(
            "{left} {op_sql}{} {right}",
            if *all { " ALL" } else { "" }
        );
        if !parts.order.is_empty() {
            let keys: Vec<String> = parts
                .order
                .iter()
                .map(|(expr, asc)| format!("{expr}{}", if *asc { "" } else { " DESC" }))
                .collect();
            out.push_str(&format!(" ORDER BY {}", keys.join(", ")));
        }
        if let Some(limit) = parts.limit {
            out.push_str(&format!(" LIMIT {limit}"));
        }
        if let Some(offset) = parts.offset {
            out.push_str(&format!(" OFFSET {offset}"));
        }
        return Ok(out);
    }
    let items = parts.items.as_ref().ok_or_else(|| {
        "emit: relation chain has no project (unsupported query shape)".to_string()
    })?;
    let mut select_items = Vec::new();
    if parts.wildcard {
        select_items.push("*".to_string());
    }
    select_items.extend(items.iter().cloned());
    let mut out = String::from("SELECT ");
    if !parts.distinct_on.is_empty() {
        out.push_str(&format!(
            "DISTINCT ON ({}) ",
            parts.distinct_on.join(", ")
        ));
    } else if parts.distinct {
        out.push_str("DISTINCT ");
    }
    out.push_str(&select_items.join(", "));
    if let Some(from) = &parts.from {
        out.push_str(&format!(" FROM {from}"));
    }
    let wheres: Vec<String> = parts
        .filters
        .iter()
        .filter(|(below, _)| !parts.has_aggregate || *below)
        .map(|(_, value)| render_expr(module, *value, dialect))
        .collect::<Result<_, _>>()?;
    let havings: Vec<String> = if parts.has_aggregate {
        parts
            .filters
            .iter()
            .filter(|(below, _)| !*below)
            .map(|(_, value)| render_expr(module, *value, dialect))
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };
    if !wheres.is_empty() {
        out.push_str(&format!(" WHERE {}", wheres.join(" AND ")));
    }
    if !parts.group_by.is_empty() {
        out.push_str(&format!(" GROUP BY {}", parts.group_by.join(", ")));
    }
    if !havings.is_empty() {
        out.push_str(&format!(" HAVING {}", havings.join(" AND ")));
    }
    if !parts.order.is_empty() {
        let keys: Vec<String> = parts
            .order
            .iter()
            .map(|(expr, asc)| format!("{expr}{}", if *asc { "" } else { " DESC" }))
            .collect();
        out.push_str(&format!(" ORDER BY {}", keys.join(", ")));
    }
    if let Some(limit) = parts.limit {
        out.push_str(&format!(" LIMIT {limit}"));
    }
    if let Some(offset) = parts.offset {
        out.push_str(&format!(" OFFSET {offset}"));
    }
    Ok(out)
}

fn render_from(module: &Module, value: ValueId, dialect: Dialect) -> Result<Option<String>, String> {
    let op = op_of(module, value)?;
    match op.name.as_str() {
        "std.values" => Ok(None),
        "std.scan" => {
            let table = attr_str(op, "table")
                .ok_or_else(|| "std.scan missing table".to_string())?;
            let mut out = ident(table, dialect);
            if let Some(alias) = attr_str(op, "alias") {
                out.push_str(&format!(" AS {}", ident(alias, dialect)));
            }
            Ok(Some(out))
        }
        "std.join" => {
            let left = render_from(module, op.operands[0], dialect)?
                .ok_or_else(|| "emit: join left is not a table expression".to_string())?;
            let right = render_from(module, op.operands[1], dialect)?
                .ok_or_else(|| "emit: join right is not a table expression".to_string())?;
            let on = render_expr(module, op.operands[2], dialect)?;
            let kind = attr_str(op, "kind").unwrap_or("inner");
            let join_kw = match kind {
                "inner" => "JOIN",
                "left" => "LEFT JOIN",
                other => return Err(format!("emit: unsupported join kind `{other}`")),
            };
            Ok(Some(format!("{left} {join_kw} {right} ON {on}")))
        }
        name if is_comment_op(name) => {
            let inner = render_from(module, op.operands[0], dialect)?
                .ok_or_else(|| "emit: comment around non-table from".to_string())?;
            apply_comment(&inner, op).map(Some)
        }
        other => Err(format!("emit: unsupported from op `{other}`")),
    }
}

fn collect_ctes(module: &Module, root: ValueId, dialect: Dialect) -> Result<Vec<String>, String> {
    let root_op = op_of(module, root)?;
    // Locate the root op in a block.  Comment wrappers share the enclosing block.
    let op_id = (0..module.ops.len())
        .find(|index| std::ptr::eq(&module.ops[*index], root_op))
        .ok_or_else(|| "emit: cannot locate root op".to_string())?;
    let block = module
        .blocks
        .iter()
        .find(|block| block.ops.iter().any(|id| id.0 as usize == op_id))
        .ok_or_else(|| "emit: root op is not in a block".to_string())?;
    let mut out = Vec::new();
    for op_id in &block.ops {
        let op = &module.ops[op_id.0 as usize];
        if op.name != "std.cte" {
            continue;
        }
        let name = attr_str(op, "name").ok_or_else(|| "std.cte missing name".to_string())?;
        let region = op
            .regions
            .first()
            .ok_or_else(|| "std.cte missing body region".to_string())?;
        let body_block = module
            .regions
            .get(region.0 as usize)
            .and_then(|region| region.blocks.first())
            .ok_or_else(|| "std.cte body region has no block".to_string())?;
        let ret = module
            .blocks
            .get(body_block.0 as usize)
            .and_then(|block| block.terminator)
            .ok_or_else(|| "std.cte body block has no terminator".to_string())?;
        let ret_op = &module.ops[ret.0 as usize];
        if ret_op.name != "std.return" {
            return Err("std.cte body block terminator is not std.return".to_string());
        }
        let body = render_query(module, ret_op.operands[0], dialect)?;
        let names_len = attr_int(op, "names_len").unwrap_or(0).max(0) as usize;
        let mut cols = Vec::new();
        for index in 0..names_len {
            if let Some(col) = attr_str(op, &format!("names.{index}")) {
                cols.push(ident(col, dialect));
            }
        }
        let cols = if cols.is_empty() {
            String::new()
        } else {
            format!("({})", cols.join(", "))
        };
        out.push(format!("{}{} AS ({body})", ident(name, dialect), cols));
    }
    Ok(out)
}

fn render_mysql_upsert(
    module: &Module,
    op: &Operation,
    dialect: Dialect,
) -> Result<String, String> {
    let table = attr_str(op, "table").ok_or_else(|| "mysql upsert missing table".to_string())?;
    let columns_len = attr_int(op, "columns_len").unwrap_or(0).max(0) as usize;
    let columns: Vec<String> = (0..columns_len)
        .filter_map(|index| attr_str(op, &format!("columns.{index}")).map(|c| ident(c, dialect)))
        .collect();
    let values_rows = attr_int(op, "values_rows").unwrap_or(0).max(0) as usize;
    let values_len = attr_int(op, "values_len").unwrap_or(0).max(0) as usize;
    let assignments_len = attr_int(op, "assignments_len").unwrap_or(0).max(0) as usize;
    let mut operands = op.operands.iter().skip(1);
    let mut values = Vec::with_capacity(values_len);
    for _ in 0..values_len {
        let value = operands
            .next()
            .ok_or_else(|| "mysql upsert missing value operand".to_string())?;
        values.push(render_expr(module, *value, dialect)?);
    }
    let mut assignments = Vec::with_capacity(assignments_len);
    for index in 0..assignments_len {
        let value = operands
            .next()
            .ok_or_else(|| "mysql upsert missing assignment operand".to_string())?;
        let column = attr_str(op, &format!("assignment_columns.{index}"))
            .ok_or_else(|| "mysql upsert missing assignment column".to_string())?;
        assignments.push(format!(
            "{} = {}",
            ident(column, dialect),
            render_expr(module, *value, dialect)?
        ));
    }
    let mut out = format!("INSERT INTO {}", ident(table, dialect));
    if !columns.is_empty() {
        out.push_str(&format!(" ({})", columns.join(", ")));
    }
    out.push_str(" VALUES ");
    let rows_count = if values_rows == 0 { 1 } else { values_rows };
    let row_width = if rows_count == 0 {
        values.len()
    } else {
        values.len() / rows_count
    };
    let mut rows = Vec::new();
    for row in 0..rows_count {
        let start = (row * row_width).min(values.len());
        let end = ((row + 1) * row_width).min(values.len());
        rows.push(format!("({})", values[start..end].join(", ")));
    }
    out.push_str(&rows.join(", "));
    out.push_str(" ON DUPLICATE KEY UPDATE ");
    out.push_str(&assignments.join(", "));
    Ok(out)
}

/// Emit canonical SQL for a lowered IR module in `dialect`.
pub fn emit_sql(module: &Module, root: ValueId, dialect: Dialect) -> Result<String, String> {
    // DuckDB syntax-tree IR uses dialect nodes (`duckdb.rule`/`duckdb.token`/
    // `duckdb.option`/`duckdb.trivia`) and is rendered by a dedicated tree
    // walker that preserves token order and trivia anchors.
    if let Ok(op) = op_of(module, root) {
        if op.name.starts_with("duckdb.") {
            return render_duckdb_tree(module, root, dialect);
        }
    }
    // Whole-module verify is the caller's contract; still reject unknown values
    // eagerly via the render walk.
    render_value(module, root, dialect)
}

fn render_duckdb_tree(module: &Module, root: ValueId, dialect: Dialect) -> Result<String, String> {
    use std::collections::BTreeMap;
    let mut trivia: BTreeMap<i64, Vec<(String, String)>> = BTreeMap::new();
    for op in &module.ops {
        if op.name != "duckdb.trivia" {
            continue;
        }
        let before = attr_int(op, "before_token")
            .ok_or_else(|| "duckdb.trivia missing before_token".to_string())?;
        let kind = attr_str(op, "kind").unwrap_or("block").to_string();
        let text = attr_str(op, "text")
            .ok_or_else(|| "duckdb.trivia missing text".to_string())?
            .to_string();
        trivia.entry(before).or_default().push((kind, text));
    }
    let mut out = String::new();
    let mut token_index = 0i64;
    render_duckdb_node(
        module,
        root,
        dialect,
        &trivia,
        &mut token_index,
        &mut out,
    )?;
    emit_duckdb_trivia(&trivia, token_index, &mut out);
    let max_anchor = trivia.keys().next_back().copied().unwrap_or(0);
    for anchor in token_index + 1..=max_anchor {
        emit_duckdb_trivia(&trivia, anchor, &mut out);
    }
    Ok(out.trim().to_string())
}

fn emit_duckdb_trivia(
    trivia: &std::collections::BTreeMap<i64, Vec<(String, String)>>,
    anchor: i64,
    out: &mut String,
) {
    if let Some(entries) = trivia.get(&anchor) {
        for (kind, text) in entries {
            if !out.is_empty() && !out.ends_with(|c: char| c.is_whitespace()) {
                out.push(' ');
            }
            out.push_str(text);
            if matches!(kind.as_str(), "line_dash" | "line_hash") {
                out.push('\n');
            } else {
                out.push(' ');
            }
        }
    }
}

fn push_duckdb_token(out: &mut String, token: &str) {
    if !out.is_empty() && !out.ends_with(|c: char| c.is_whitespace()) {
        out.push(' ');
    }
    out.push_str(token);
}

fn render_duckdb_node(
    module: &Module,
    value: ValueId,
    dialect: Dialect,
    trivia: &std::collections::BTreeMap<i64, Vec<(String, String)>>,
    token_index: &mut i64,
    out: &mut String,
) -> Result<(), String> {
    let op = op_of(module, value)?;
    match op.name.as_str() {
        "duckdb.option" => {
            let input = *op
                .operands
                .first()
                .ok_or_else(|| "duckdb.option missing input".to_string())?;
            render_duckdb_node(module, input, dialect, trivia, token_index, out)
        }
        "duckdb.rule" => {
            for child in &op.operands {
                render_duckdb_node(module, *child, dialect, trivia, token_index, out)?;
            }
            Ok(())
        }
        "duckdb.token" => {
            let text = attr_str(op, "text")
                .ok_or_else(|| "duckdb.token missing text".to_string())?;
            emit_duckdb_trivia(trivia, *token_index, out);
            push_duckdb_token(out, text);
            *token_index += 1;
            Ok(())
        }
        "duckdb.qualify" => {
            render_duckdb_node(module, op.operands[0], dialect, trivia, token_index, out)?;
            push_duckdb_token(out, "QUALIFY");
            push_duckdb_token(out, &render_expr(module, op.operands[1], dialect)?);
            Ok(())
        }
        "duckdb.try_cast" => {
            let input = render_expr(module, op.operands[0], dialect)?;
            let target = attr_str(op, "target_type")
                .ok_or_else(|| "duckdb.try_cast missing target_type".to_string())?;
            push_duckdb_token(out, &format!("TRY_CAST({input} AS {target})"));
            Ok(())
        }
        "duckdb.interval" => {
            let value = attr_str(op, "value").unwrap_or("");
            let unit = attr_str(op, "unit").unwrap_or("");
            push_duckdb_token(out, &format!("INTERVAL {value} {unit}").trim_end());
            Ok(())
        }
        "duckdb.list_literal" => {
            let items: Result<Vec<_>, String> = op
                .operands
                .iter()
                .map(|value| render_expr(module, *value, dialect))
                .collect();
            push_duckdb_token(out, &format!("[{}]", items?.join(", ")));
            Ok(())
        }
        "duckdb.struct_literal" => {
            let fields = attr_str(op, "fields").unwrap_or("");
            let names: Vec<&str> = fields.split(',').filter(|s| !s.is_empty()).collect();
            let values: Result<Vec<_>, String> = op
                .operands
                .iter()
                .map(|value| render_expr(module, *value, dialect))
                .collect();
            let values = values?;
            let parts: Vec<String> = names
                .iter()
                .zip(values.iter())
                .map(|(name, value)| format!("'{}': {value}", name.replace('\'', "''")))
                .collect();
            push_duckdb_token(out, &format!("{{{}}}", parts.join(", ")));
            Ok(())
        }
        "duckdb.map_literal" => {
            let values: Result<Vec<_>, String> = op
                .operands
                .iter()
                .map(|value| render_expr(module, *value, dialect))
                .collect();
            let values = values?;
            let mut pairs = Vec::new();
            for pair in values.chunks(2) {
                if pair.len() == 2 {
                    pairs.push(format!("{}: {}", pair[0], pair[1]));
                }
            }
            push_duckdb_token(out, &format!("MAP {{{}}}", pairs.join(", ")));
            Ok(())
        }
        "duckdb.lambda" => {
            let params = attr_str(op, "params").unwrap_or("");
            let body = render_expr(module, op.operands[0], dialect)?;
            push_duckdb_token(out, &format!("({params}) -> {body}"));
            Ok(())
        }
        other => Err(format!("emit: unsupported duckdb tree op `{other}`")),
    }
}


/// Emit canonical SQL from an IR module in one of the three active source dialects.
pub fn emit_ir_sql(
    module: &Module,
    root: ValueId,
    dialect: crate::SqlDialect,
) -> Result<String, String> {
    let dialect = match dialect {
        crate::SqlDialect::Pg => Dialect::Pg,
        crate::SqlDialect::MySql => Dialect::Mysql,
        crate::SqlDialect::Sqlite => Dialect::Sqlite,
        crate::SqlDialect::DuckDb => Dialect::Duckdb,
    };
    emit_sql(module, root, dialect)
}
