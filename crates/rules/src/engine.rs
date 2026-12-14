//! The CEL engine: load-time compilation and validation of conditions, and bounded evaluation
//! against events.

use cel::common::ast::{CallExpr, EntryExpr, Expr, IdedExpr, LiteralValue, SourceInfo};
use cel::objects::{Key, Map};
use cel::{Context, Env, ExecutionError, RuntimeOptions, Value};
use serde_json::Value as Json;
use sfd_core::processor::ClassifiedEvent;
use std::collections::{BTreeMap, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use crate::diagnostics::{EvalError, EvalErrorKind};
use crate::functions::{
    self, Cidr, DET_RANGE, HELPERS, METER_FN, METER_SHALLOW_FN, METER_VAR, Meter,
};
use crate::limits::{Limits, ceilings};

/// Variables a condition may reference.
pub const VARIABLES: &[&str] = &[
    "kind",
    "source_id",
    "event_id",
    "event_time",
    "classification",
    "entities",
    "entity_ids",
    "attributes",
    "is_late",
    "is_correction",
];

const TYPE_IDENTS: &[&str] = &[
    "bool",
    "int",
    "uint",
    "double",
    "string",
    "bytes",
    "list",
    "map",
    "null_type",
    "type",
];

/// Operators and standard functions conditions may call.
pub const STANDARD_FUNCTIONS: &[&str] = &[
    "_?_:_",
    "_&&_",
    "_||_",
    "!_",
    "_-_",
    "_+_",
    "_*_",
    "_/_",
    "_%_",
    "_==_",
    "_!=_",
    "_>=_",
    "_<=_",
    "_>_",
    "_<_",
    "-_",
    "_[_]",
    "@in",
    "@not_strictly_false",
    "size",
    "contains",
    "startsWith",
    "endsWith",
    "int",
    "uint",
    "double",
    "string",
    "bool",
    "dyn",
    "type",
    "timestamp",
    "duration",
    "getFullYear",
    "getMonth",
    "getDayOfYear",
    "getDayOfMonth",
    "getDate",
    "getDayOfWeek",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
];

fn helper_arity(name: &str) -> &'static [usize] {
    match name {
        "lookup" => &[2, 3],
        "is_ip" | "lower" | "upper" => &[1],
        "sigma_match" | "sigma_cmp" => &[3],
        _ => &[2],
    }
}

/// A validated, rewritten condition.
#[derive(Debug, Clone)]
pub(crate) struct Condition {
    pub expr: IdedExpr,
    pub regexes: Vec<String>,
}

/// A problem in a condition, with its 1-based position (0 when unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConditionError {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

/// Parses and validates every condition.
pub(crate) fn compile_conditions(
    sources: &[String],
    limits: &Limits,
) -> Result<Vec<Result<Condition, Vec<ConditionError>>>, String> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("sfd-rules-compile".into())
            .stack_size(ceilings::PARSE_STACK_BYTES)
            .spawn_scoped(scope, || {
                catch_unwind(AssertUnwindSafe(|| {
                    let env = Env::stdlib().with_optional_support(false);
                    sources
                        .iter()
                        .map(|s| compile_one(&env, s, limits))
                        .collect::<Vec<_>>()
                }))
            })
            .map_err(|e| format!("cannot start the rule compiler thread: {e}"))?;
        match handle.join() {
            Ok(Ok(v)) => Ok(v),
            _ => Err("the rule compiler panicked".to_owned()),
        }
    })
}

fn err(line: u32, column: u32, message: impl Into<String>) -> Vec<ConditionError> {
    vec![ConditionError {
        line,
        column,
        message: message.into(),
    }]
}

fn compile_one(env: &Env, src: &str, limits: &Limits) -> Result<Condition, Vec<ConditionError>> {
    if src.trim().is_empty() {
        return Err(err(0, 0, "condition is empty"));
    }
    if src.len() > limits.max_expression_bytes {
        return Err(err(
            0,
            0,
            format!(
                "condition is {} bytes, more than the limit of {}",
                src.len(),
                limits.max_expression_bytes
            ),
        ));
    }
    prescan(src, limits.max_nesting)?;
    let (mut expr, info) = env
        .parser()
        .max_recursion_depth(limits.max_nesting)
        .parse_with_source_info(src)
        .map_err(|errs| {
            errs.errors
                .iter()
                .take(10)
                .map(|e| ConditionError {
                    line: u32::try_from(e.pos.0).unwrap_or(0),
                    column: u32::try_from(e.pos.1).unwrap_or(0),
                    message: clean_parse_message(&e.msg),
                })
                .collect::<Vec<_>>()
        })?;
    // Shape check: a literal that is not a bool, or a list or map literal, can never be a
    // condition.
    const NON_BOOL: &[&str] = &[
        "_+_",
        "_-_",
        "_*_",
        "_/_",
        "_%_",
        "-_",
        "size",
        "int",
        "uint",
        "double",
        "string",
        "timestamp",
        "duration",
        "type",
        "lower",
        "upper",
        "getFullYear",
        "getMonth",
        "getDayOfYear",
        "getDayOfMonth",
        "getDate",
        "getDayOfWeek",
        "getHours",
        "getMinutes",
        "getSeconds",
        "getMilliseconds",
    ];
    let non_bool = match &expr.expr {
        Expr::Literal(LiteralValue::Boolean(_)) => false,
        Expr::Literal(_) | Expr::List(_) | Expr::Map(_) | Expr::Struct(_) => true,
        Expr::Call(c) => NON_BOOL.contains(&c.func_name.as_str()),
        _ => false,
    };
    if non_bool {
        return Err(err(1, 1, "condition must evaluate to a bool"));
    }
    let mut v = Validator {
        src,
        info: &info,
        limits,
        nodes: 0,
        comp_depth: 0,
        scope: Vec::new(),
        errors: Vec::new(),
        regexes: Vec::new(),
        compiled: BTreeMap::new(),
    };
    v.walk(&expr);
    if v.errors.is_empty() {
        let mut accus = Vec::new();
        v.amplification(&expr, &mut accus);
    }
    if !v.errors.is_empty() {
        v.errors.truncate(20);
        return Err(v.errors);
    }
    let regexes = v.regexes;
    let mut next_id = max_id(&expr) + 1;
    rewrite_ranges(&mut expr, &mut next_id);
    insert_meters(&mut expr, &mut Vec::new(), &mut next_id);
    Ok(Condition { expr, regexes })
}

fn clean_parse_message(m: &str) -> String {
    let m = if m.contains("OtherError") {
        if let Some(i) = m.find("msg: \"") {
            let rest = &m[i + 6..];
            rest.split('"').next().unwrap_or(rest)
        } else {
            "syntax error"
        }
    } else {
        m
    };
    m.chars().take(200).collect()
}

fn prescan(src: &str, max: u16) -> Result<(), Vec<ConditionError>> {
    let (mut line, mut col) = (1u32, 0u32);
    let mut depth = 0u32;
    let mut chars = src.chars().peekable();
    let mut quote: Option<(char, bool, bool)> = None;
    let mut prev_raw = false;
    while let Some(c) = chars.next() {
        col += 1;
        if c == '\n' {
            line += 1;
            col = 0;
        }
        match quote {
            Some((q, triple, raw)) => {
                if c == '\\' && !raw {
                    chars.next();
                    col += 1;
                } else if c == q {
                    if triple {
                        let mut ahead = chars.clone();
                        if ahead.next() == Some(q) && ahead.next() == Some(q) {
                            chars.next();
                            chars.next();
                            col += 2;
                            quote = None;
                        }
                    } else {
                        quote = None;
                    }
                }
            }
            None => match c {
                '\'' | '"' => {
                    let mut ahead = chars.clone();
                    let triple = ahead.next() == Some(c) && ahead.next() == Some(c);
                    if triple {
                        chars.next();
                        chars.next();
                        col += 2;
                    }
                    quote = Some((c, triple, prev_raw));
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    if depth > u32::from(max) {
                        return Err(err(
                            line,
                            col,
                            format!("nesting deeper than the limit of {max}"),
                        ));
                    }
                }
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ => {}
            },
        }
        prev_raw = quote.is_none() && matches!(c, 'r' | 'R');
    }
    Ok(())
}

fn max_id(e: &IdedExpr) -> u64 {
    let mut m = e.id;
    for_each_child(e, |c| m = m.max(max_id(c)));
    m
}

fn for_each_child<'a>(e: &'a IdedExpr, mut f: impl FnMut(&'a IdedExpr)) {
    match &e.expr {
        Expr::Call(c) => {
            if let Some(t) = &c.target {
                f(t);
            }
            c.args.iter().for_each(f);
        }
        Expr::Comprehension(c) => {
            f(&c.iter_range);
            f(&c.accu_init);
            f(&c.loop_cond);
            f(&c.loop_step);
            f(&c.result);
        }
        Expr::List(l) => l.elements.iter().for_each(f),
        Expr::Map(m) => {
            for en in &m.entries {
                if let EntryExpr::MapEntry(me) = &en.expr {
                    f(&me.key);
                    f(&me.value);
                }
            }
        }
        Expr::Struct(s) => {
            for en in &s.entries {
                if let EntryExpr::StructField(sf) = &en.expr {
                    f(&sf.value);
                }
            }
        }
        Expr::Select(s) => f(&s.operand),
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

fn rewrite_ranges(e: &mut IdedExpr, next_id: &mut u64) {
    match &mut e.expr {
        Expr::Comprehension(c) => {
            rewrite_ranges(&mut c.iter_range, next_id);
            rewrite_ranges(&mut c.accu_init, next_id);
            rewrite_ranges(&mut c.loop_cond, next_id);
            rewrite_ranges(&mut c.loop_step, next_id);
            rewrite_ranges(&mut c.result, next_id);
            let inner = std::mem::take(&mut c.iter_range);
            c.iter_range = IdedExpr {
                id: *next_id,
                expr: Expr::Call(CallExpr {
                    func_name: DET_RANGE.to_owned(),
                    target: None,
                    args: vec![inner],
                }),
            };
            *next_id += 1;
        }
        Expr::Call(c) => {
            if let Some(t) = c.target.as_mut() {
                rewrite_ranges(t, next_id);
            }
            for a in &mut c.args {
                rewrite_ranges(a, next_id);
            }
        }
        Expr::List(l) => {
            for a in &mut l.elements {
                rewrite_ranges(a, next_id);
            }
        }
        Expr::Map(m) => {
            for en in &mut m.entries {
                if let EntryExpr::MapEntry(me) = &mut en.expr {
                    rewrite_ranges(&mut me.key, next_id);
                    rewrite_ranges(&mut me.value, next_id);
                }
            }
        }
        Expr::Select(s) => rewrite_ranges(&mut s.operand, next_id),
        Expr::Struct(_) | Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

fn wrap(e: &mut IdedExpr, func: &str, next_id: &mut u64) {
    let inner = std::mem::take(e);
    *e = IdedExpr {
        id: *next_id,
        expr: Expr::Call(CallExpr {
            func_name: func.to_owned(),
            target: None,
            args: vec![inner],
        }),
    };
    *next_id += 1;
}

fn needs_meter(e: &IdedExpr, accus: &[String]) -> bool {
    match &e.expr {
        Expr::Literal(_) => false,
        Expr::Ident(name) => !accus.iter().any(|a| a == name),
        _ => true,
    }
}

fn insert_meters(e: &mut IdedExpr, accus: &mut Vec<String>, next_id: &mut u64) {
    match &mut e.expr {
        Expr::Comprehension(c) => {
            insert_meters(&mut c.iter_range, accus, next_id);
            insert_meters(&mut c.accu_init, accus, next_id);
            accus.push(c.accu_var.clone());
            insert_meters(&mut c.loop_cond, accus, next_id);
            insert_meters(&mut c.loop_step, accus, next_id);
            insert_meters(&mut c.result, accus, next_id);
            accus.pop();
        }
        Expr::Call(c) => {
            if let Some(t) = c.target.as_mut() {
                insert_meters(t, accus, next_id);
            }
            for a in &mut c.args {
                insert_meters(a, accus, next_id);
            }
            let name = c.func_name.clone();
            if matches!(
                name.as_str(),
                "_&&_" | "_||_" | "_?_:_" | "!_" | "@not_strictly_false"
            ) || name == DET_RANGE
                || name == METER_FN
                || name == METER_SHALLOW_FN
            {
                return;
            }
            let member = c.target.is_some();
            let mut slots: Vec<&mut IdedExpr> = Vec::new();
            if let Some(t) = c.target.as_mut() {
                slots.push(t);
            }
            slots.extend(c.args.iter_mut());
            for (pos, a) in slots.into_iter().enumerate() {
                let skip = match name.as_str() {
                    "_[_]" => pos == 0,
                    "lookup" | "has_path" => pos == 0 || pos == 2,
                    _ => false,
                };
                if skip || !needs_meter(a, accus) {
                    continue;
                }
                let f = if name == "size" && (member || pos == 0) {
                    METER_SHALLOW_FN
                } else {
                    METER_FN
                };
                wrap(a, f, next_id);
            }
        }
        Expr::List(l) => {
            for el in &mut l.elements {
                insert_meters(el, accus, next_id);
                if needs_meter(el, accus) {
                    wrap(el, METER_FN, next_id);
                }
            }
        }
        Expr::Map(m) => {
            for en in &mut m.entries {
                if let EntryExpr::MapEntry(me) = &mut en.expr {
                    insert_meters(&mut me.key, accus, next_id);
                    insert_meters(&mut me.value, accus, next_id);
                    if needs_meter(&me.key, accus) {
                        wrap(&mut me.key, METER_FN, next_id);
                    }
                    if needs_meter(&me.value, accus) {
                        wrap(&mut me.value, METER_FN, next_id);
                    }
                }
            }
        }
        Expr::Select(sel) => insert_meters(&mut sel.operand, accus, next_id),
        Expr::Struct(_) | Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

fn line_col(src: &str, offset: u32) -> (u32, u32) {
    let (mut line, mut col) = (1u32, 1u32);
    for c in src.chars().take(offset as usize) {
        if c == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

struct Validator<'a> {
    src: &'a str,
    info: &'a SourceInfo,
    limits: &'a Limits,
    nodes: usize,
    comp_depth: usize,
    scope: Vec<String>,
    errors: Vec<ConditionError>,
    regexes: Vec<String>,
    compiled: BTreeMap<String, ()>,
}

impl Validator<'_> {
    fn report(&mut self, e: &IdedExpr, message: impl Into<String>) {
        let (line, column) = self
            .info
            .offset_for(e.id)
            .map(|(start, _)| line_col(self.src, start))
            .unwrap_or((0, 0));
        self.errors.push(ConditionError {
            line,
            column,
            message: message.into(),
        });
    }

    fn walk(&mut self, e: &IdedExpr) {
        self.nodes += 1;
        if self.nodes == self.limits.max_ast_nodes + 1 {
            self.report(
                e,
                format!(
                    "condition has more than {} AST nodes",
                    self.limits.max_ast_nodes
                ),
            );
        }
        match &e.expr {
            Expr::Ident(name) => {
                let known = VARIABLES.contains(&name.as_str())
                    || TYPE_IDENTS.contains(&name.as_str())
                    || self.scope.iter().any(|s| s == name);
                if !known {
                    self.report(
                        e,
                        format!(
                            "unknown variable `{name}` (available: {})",
                            VARIABLES.join(", ")
                        ),
                    );
                }
            }
            Expr::Call(c) => {
                self.check_call(e, c);
                if let Some(t) = &c.target {
                    self.walk(t);
                }
                for a in &c.args {
                    self.walk(a);
                }
            }
            Expr::Comprehension(c) => {
                self.comp_depth += 1;
                if self.comp_depth > self.limits.max_comprehension_nesting {
                    self.report(
                        e,
                        format!(
                            "comprehensions nested deeper than the limit of {}",
                            self.limits.max_comprehension_nesting
                        ),
                    );
                }
                if appends_computed_values(c) {
                    self.report(
                        e,
                        "`map` with a transform is not supported: its result size is the range \
                         size times the transform's (use all, exists, exists_one or filter)",
                    );
                }
                self.walk(&c.iter_range);
                self.walk(&c.accu_init);
                let pushed = 2 + usize::from(c.iter_var2.is_some());
                self.scope.push(c.iter_var.clone());
                self.scope.push(c.accu_var.clone());
                if let Some(v2) = &c.iter_var2 {
                    self.scope.push(v2.clone());
                }
                self.walk(&c.loop_cond);
                self.walk(&c.loop_step);
                self.walk(&c.result);
                self.scope.truncate(self.scope.len() - pushed);
                self.comp_depth -= 1;
            }
            Expr::Struct(_) => {
                self.report(e, "struct literals are not supported");
            }
            Expr::Unspecified => self.report(e, "unsupported expression"),
            Expr::Select(_) | Expr::List(_) | Expr::Map(_) | Expr::Literal(_) => {
                for_each_child_collect(e)
                    .into_iter()
                    .for_each(|c| self.walk(c));
            }
        }
    }

    fn check_call(&mut self, e: &IdedExpr, c: &CallExpr) {
        let name = c.func_name.as_str();
        let is_helper = HELPERS.contains(&name);
        if !is_helper && !STANDARD_FUNCTIONS.contains(&name) {
            let what = if c.target.is_some() {
                "method"
            } else {
                "function"
            };
            self.report(
                e,
                format!(
                    "unknown {what} `{name}` (see the documented standard functions and helpers)"
                ),
            );
            return;
        }
        if !is_helper {
            return;
        }
        let args: Vec<&IdedExpr> = c.target.iter().map(|t| &**t).chain(c.args.iter()).collect();
        let allowed = helper_arity(name);
        if !allowed.contains(&args.len()) {
            self.report(
                e,
                format!(
                    "`{name}` takes {} argument(s), got {}",
                    allowed
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(" or "),
                    args.len()
                ),
            );
            return;
        }
        let lit_str = |a: &IdedExpr| match &a.expr {
            Expr::Literal(LiteralValue::String(s)) => Some(s.inner().to_owned()),
            _ => None,
        };
        match name {
            "matches" => match lit_str(args[1]) {
                None => self.report(
                    args[1],
                    "the pattern of `matches` must be a string literal (it is compiled at load)",
                ),
                Some(p) => self.compile_regex(args[1], p),
            },
            "ip_in_cidr" => {
                let mut check = |a: &IdedExpr, s: String| {
                    if let Err(m) = Cidr::parse(&s) {
                        self.report(a, m);
                    }
                };
                match &args[1].expr {
                    Expr::Literal(LiteralValue::String(s)) => check(args[1], s.inner().to_owned()),
                    Expr::List(l) => {
                        for el in &l.elements {
                            if let Some(s) = lit_str(el) {
                                check(el, s);
                            }
                        }
                    }
                    _ => {}
                }
            }
            "lookup" | "has_path" => {
                if let Some(p) = lit_str(args[1])
                    && (p.is_empty() || p.split('.').any(str::is_empty))
                {
                    self.report(args[1], format!("invalid path {p:?}"));
                }
            }
            "sigma_cmp" => {
                if let Some(op) = lit_str(args[1])
                    && !matches!(op.as_str(), "lt" | "lte" | "gt" | "gte")
                {
                    self.report(args[1], format!("unknown comparison {op:?}"));
                }
            }
            _ => {}
        }
    }

    fn amplification(&mut self, e: &IdedExpr, accus: &mut Vec<String>) -> u64 {
        const SMALL: &[&str] = &[
            "_&&_",
            "_||_",
            "!_",
            "_==_",
            "_!=_",
            "_<_",
            "_<=_",
            "_>_",
            "_>=_",
            "-_",
            "_-_",
            "_*_",
            "_/_",
            "_%_",
            "@in",
            "@not_strictly_false",
            "size",
            "contains",
            "startsWith",
            "endsWith",
            "int",
            "uint",
            "double",
            "bool",
            "type",
            "timestamp",
            "duration",
            "getFullYear",
            "getMonth",
            "getDayOfYear",
            "getDayOfMonth",
            "getDate",
            "getDayOfWeek",
            "getHours",
            "getMinutes",
            "getSeconds",
            "getMilliseconds",
            "has_path",
            "ip_in_cidr",
            "is_ip",
            "icontains",
            "istarts_with",
            "iends_with",
            "iequals",
            "wildcard",
            "iwildcard",
            "iin",
            "any_in",
            "matches",
            "sigma_match",
            "sigma_cmp",
        ];
        let k = match &e.expr {
            Expr::Literal(_) | Expr::Unspecified | Expr::Struct(_) => 0,
            Expr::Ident(_) => 1,
            Expr::Select(sel) => self.amplification(&sel.operand, accus),
            Expr::List(l) => l
                .elements
                .iter()
                .map(|x| self.amplification(x, accus))
                .fold(0u64, u64::saturating_add),
            Expr::Map(m) => {
                let mut sum = 0u64;
                for en in &m.entries {
                    if let EntryExpr::MapEntry(me) = &en.expr {
                        sum = sum
                            .saturating_add(self.amplification(&me.key, accus))
                            .saturating_add(self.amplification(&me.value, accus));
                    }
                }
                sum
            }
            Expr::Comprehension(c) => {
                let range = self.amplification(&c.iter_range, accus);
                self.amplification(&c.accu_init, accus);
                accus.push(c.accu_var.clone());
                self.amplification(&c.loop_cond, accus);
                self.amplification(&c.loop_step, accus);
                self.amplification(&c.result, accus);
                accus.pop();
                range
            }
            Expr::Call(c) => {
                let args: Vec<&IdedExpr> =
                    c.target.iter().map(|t| &**t).chain(c.args.iter()).collect();
                let ks: Vec<u64> = args.iter().map(|a| self.amplification(a, accus)).collect();
                let name = c.func_name.as_str();
                match name {
                    "_+_" if matches!(&args.first().map(|a| &a.expr), Some(Expr::Ident(a)) if accus.contains(a)) => {
                        ks.get(1).copied().unwrap_or(0).max(1)
                    }
                    "_+_" => ks.iter().fold(0u64, |a, b| a.saturating_add(*b)),
                    "_?_:_" => ks.iter().skip(1).copied().max().unwrap_or(0),
                    "_[_]" => ks.first().copied().unwrap_or(0),
                    "lookup" => ks
                        .first()
                        .copied()
                        .unwrap_or(0)
                        .max(ks.get(2).copied().unwrap_or(0)),
                    _ if SMALL.contains(&name) => 0,
                    _ => ks.iter().copied().max().unwrap_or(0),
                }
            }
        };
        if k > self.limits.max_amplification && self.errors.is_empty() {
            self.report(
                e,
                format!(
                    "this expression can build a value from {k} input-sized parts, more than \
                     the limit of {} (string or list amplification)",
                    self.limits.max_amplification
                ),
            );
        }
        k
    }

    fn compile_regex(&mut self, at: &IdedExpr, p: String) {
        if p.len() > self.limits.max_regex_pattern_bytes {
            self.report(
                at,
                format!(
                    "regular expression is longer than {} bytes",
                    self.limits.max_regex_pattern_bytes
                ),
            );
            return;
        }
        if self.compiled.contains_key(&p) {
            return;
        }
        match build_regex(&p, self.limits) {
            Ok(_) => {
                self.compiled.insert(p.clone(), ());
                self.regexes.push(p);
            }
            Err(m) => self.report(at, format!("invalid regular expression: {m}")),
        }
    }
}

fn appends_computed_values(c: &cel::common::ast::ComprehensionExpr) -> bool {
    fn scan(e: &IdedExpr, accu: &str, var: &str) -> bool {
        if let Expr::Call(call) = &e.expr
            && call.func_name == "_+_"
            && call.target.is_none()
            && let [lhs, rhs] = call.args.as_slice()
            && matches!(&lhs.expr, Expr::Ident(a) if a == accu)
            && let Expr::List(l) = &rhs.expr
            && l.elements
                .iter()
                .any(|el| !matches!(&el.expr, Expr::Ident(v) if v == var))
        {
            return true;
        }
        let mut found = false;
        for_each_child(e, |ch| found |= scan(ch, accu, var));
        found
    }
    scan(&c.loop_step, &c.accu_var, &c.iter_var)
}

fn for_each_child_collect(e: &IdedExpr) -> Vec<&IdedExpr> {
    let mut v = Vec::new();
    for_each_child(e, |c| v.push(c));
    v
}

pub(crate) type CompiledRegex = regex_automata::meta::Regex;

pub(crate) fn build_regex(p: &str, limits: &Limits) -> Result<CompiledRegex, String> {
    use regex_automata::{meta, util::syntax};
    meta::Regex::builder()
        .syntax(syntax::Config::new().nest_limit(64))
        .configure(
            meta::Config::new()
                .nfa_size_limit(Some(limits.regex_size_limit))
                .dfa_size_limit(Some(limits.regex_size_limit)),
        )
        .build(p)
        .map_err(|e| {
            let m = e.to_string();
            m.lines()
                .last()
                .unwrap_or("invalid")
                .chars()
                .take(200)
                .collect()
        })
}

/// The runtime half: an interpreter environment with the helpers registered.
pub(crate) struct Engine {
    root: Context<'static, 'static>,
    limits: Limits,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("limits", &self.limits)
            .finish()
    }
}

impl Engine {
    pub fn new(limits: Limits, regex_sources: &[String]) -> Result<Engine, String> {
        let mut regexes = BTreeMap::new();
        let mut total = 0usize;
        for p in regex_sources {
            let re = build_regex(p, &limits)?;
            total = total.saturating_add(re.memory_usage());
            if total > limits.max_total_regex_bytes {
                return Err(format!(
                    "the rule set's regular expressions need more than {} bytes compiled \
                     (limits.max_total_regex_bytes)",
                    limits.max_total_regex_bytes
                ));
            }
            regexes.insert(p.clone(), re);
        }
        let mut env = Env::stdlib().with_optional_support(false);
        env.set_options(RuntimeOptions::default().with_max_iterations(limits.max_iterations));
        let mut root = Context::with_env(Arc::new(env));
        for (name, f) in functions::helpers(Arc::new(regexes)) {
            root.add_function(name, f)
                .map_err(|e| format!("cannot register helper `{name}`: {e}"))?;
        }
        Ok(Engine { root, limits })
    }

    /// Binds an event's variables in a fresh scope.
    pub fn bind(&self, ce: &ClassifiedEvent) -> Result<Bound<'_>, EvalError> {
        let ev = &ce.event;
        let mut conv = InputConverter {
            limits: &self.limits,
            nodes: 0,
            bytes: 0,
        };
        let attributes = conv.object(&ev.attributes, 1)?;
        let mut entities = Vec::with_capacity(ev.entities.len());
        let mut by_type: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &ev.entities {
            conv.tick()?;
            let mut m = HashMap::with_capacity(2);
            m.insert(
                Key::from("type".to_owned()),
                Value::from(e.entity_type.as_str()),
            );
            m.insert(Key::from("id".to_owned()), Value::from(e.id.as_str()));
            entities.push(Value::Map(Map { map: Arc::new(m) }));
            by_type
                .entry(e.entity_type.as_str())
                .or_default()
                .push(e.id.as_str());
        }
        let mut entity_ids = HashMap::with_capacity(by_type.len());
        for (t, mut ids) in by_type {
            ids.sort_unstable();
            ids.dedup();
            entity_ids.insert(
                Key::from(t.to_owned()),
                Value::List(Arc::new(ids.into_iter().map(Value::from).collect())),
            );
        }

        let mut ctx = self.root.new_inner_scope();
        ctx.add_variable_from_value("kind", Value::from(ev.kind.as_str()));
        ctx.add_variable_from_value("source_id", Value::from(ev.source_id.as_str()));
        ctx.add_variable_from_value("event_id", Value::from(ev.event_id.as_str()));
        ctx.add_variable_from_value("event_time", Value::Timestamp(ev.event_time.fixed_offset()));
        ctx.add_variable_from_value("classification", Value::from(ev.classification.as_str()));
        ctx.add_variable_from_value("entities", Value::List(Arc::new(entities)));
        ctx.add_variable_from_value(
            "entity_ids",
            Value::Map(Map {
                map: Arc::new(entity_ids),
            }),
        );
        ctx.add_variable_from_value("attributes", attributes);
        ctx.add_variable_from_value("is_late", Value::Bool(ce.is_late()));
        ctx.add_variable_from_value("is_correction", Value::Bool(ce.is_correction()));
        let meter = Meter::default();
        ctx.add_variable_as_val(METER_VAR, Box::new(meter.clone()));
        Ok(Bound { ctx, meter })
    }

    /// Evaluates one condition in a bound scope, with a fresh cost budget.
    pub fn eval(
        &self,
        bound: &Bound<'_>,
        cond: &Condition,
        budget: Budget,
    ) -> (Result<bool, EvalError>, u64) {
        bound.meter.reset(budget.limit);
        let r = catch_unwind(AssertUnwindSafe(|| Value::resolve(&cond.expr, &bound.ctx)));
        let spent = bound.meter.spent();
        if bound.meter.exhausted() {
            return (
                Err(EvalError::new(
                    budget.kind,
                    format!(
                        "evaluation stopped: {} ({} units left for this evaluation)",
                        match budget.kind {
                            EvalErrorKind::EventCostBudget =>
                                "the detector's per-event cost total is spent",
                            EvalErrorKind::BatchCostBudget =>
                                "the detector's per-batch cost total is spent",
                            _ => "the rule's cost budget is exhausted",
                        },
                        budget.limit
                    ),
                )),
                spent,
            );
        }
        let out = match r {
            Err(_) => Err(EvalError::new(
                EvalErrorKind::Internal,
                "the interpreter panicked",
            )),
            Ok(Err(e)) => Err(classify(e)),
            Ok(Ok(Value::Bool(b))) => Ok(b),
            Ok(Ok(other)) => Err(EvalError::new(
                EvalErrorKind::NonBoolean,
                format!("condition evaluated to {:?}, not a bool", other.type_of()),
            )),
        };
        (out, spent)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    pub limit: u64,
    pub kind: EvalErrorKind,
}

/// An event bound for evaluation: its variables and its cost meter.
pub(crate) struct Bound<'r> {
    ctx: Context<'r, 'static>,
    meter: Meter,
}

fn classify(e: ExecutionError) -> EvalError {
    #[allow(deprecated)]
    let kind = match &e {
        ExecutionError::NoSuchKey(_) | ExecutionError::IndexOutOfBounds(_) => {
            EvalErrorKind::MissingField
        }
        ExecutionError::NoSuchOverload(_)
        | ExecutionError::UnexpectedType { .. }
        | ExecutionError::UnsupportedBinaryOperator(..)
        | ExecutionError::ValuesNotComparable(..)
        | ExecutionError::UnsupportedIndex(..)
        | ExecutionError::UnsupportedTargetType { .. }
        | ExecutionError::UnsupportedKeyType(_)
        | ExecutionError::NotSupportedAsMethod { .. }
        | ExecutionError::UnsupportedMapIndex(_)
        | ExecutionError::UnsupportedListIndex(_)
        | ExecutionError::UnsupportedUnaryOperator(..) => EvalErrorKind::TypeMismatch,
        ExecutionError::IterationBudgetExceeded { .. } => EvalErrorKind::IterationBudget,
        _ => EvalErrorKind::Other,
    };
    let msg: String = format!("{e}").chars().take(300).collect();
    EvalError::new(kind, msg)
}

struct InputConverter<'l> {
    limits: &'l Limits,
    nodes: usize,
    bytes: usize,
}

impl InputConverter<'_> {
    fn tick(&mut self) -> Result<(), EvalError> {
        self.nodes += 1;
        if self.nodes > self.limits.max_input_nodes {
            return Err(EvalError::new(
                EvalErrorKind::InputLimit,
                format!("event has more than {} values", self.limits.max_input_nodes),
            ));
        }
        Ok(())
    }

    fn string(&mut self, s: &str) -> Result<Value, EvalError> {
        self.bytes = self.bytes.saturating_add(s.len());
        if self.bytes > self.limits.max_input_bytes {
            return Err(EvalError::new(
                EvalErrorKind::InputLimit,
                format!(
                    "event has more than {} bytes of strings",
                    self.limits.max_input_bytes
                ),
            ));
        }
        if s.len() > self.limits.max_input_string_bytes {
            return Err(EvalError::new(
                EvalErrorKind::InputLimit,
                format!(
                    "event has a string of {} bytes, more than {}",
                    s.len(),
                    self.limits.max_input_string_bytes
                ),
            ));
        }
        Ok(Value::from(s))
    }

    fn object(
        &mut self,
        m: &serde_json::Map<String, Json>,
        depth: usize,
    ) -> Result<Value, EvalError> {
        if depth > self.limits.max_input_depth {
            return Err(EvalError::new(
                EvalErrorKind::InputLimit,
                format!(
                    "event attributes nest deeper than {}",
                    self.limits.max_input_depth
                ),
            ));
        }
        self.tick()?;
        let mut out = HashMap::with_capacity(m.len());
        for (k, v) in m {
            self.string(k)?;
            out.insert(Key::from(k.clone()), self.value(v, depth + 1)?);
        }
        Ok(Value::Map(Map { map: Arc::new(out) }))
    }

    fn value(&mut self, v: &Json, depth: usize) -> Result<Value, EvalError> {
        match v {
            Json::Object(m) => self.object(m, depth),
            Json::Array(a) => {
                if depth > self.limits.max_input_depth {
                    return Err(EvalError::new(
                        EvalErrorKind::InputLimit,
                        format!(
                            "event attributes nest deeper than {}",
                            self.limits.max_input_depth
                        ),
                    ));
                }
                self.tick()?;
                let mut out = Vec::with_capacity(a.len().min(1024));
                for x in a {
                    out.push(self.value(x, depth + 1)?);
                }
                Ok(Value::List(Arc::new(out)))
            }
            Json::String(s) => {
                self.tick()?;
                self.string(s)
            }
            Json::Number(n) => {
                self.tick()?;
                Ok(if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Value::UInt(u)
                } else {
                    Value::Float(n.as_f64().unwrap_or(f64::NAN))
                })
            }
            Json::Bool(b) => {
                self.tick()?;
                Ok(Value::Bool(*b))
            }
            Json::Null => {
                self.tick()?;
                Ok(Value::Null)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_functions_exist_in_the_interpreter() {
        let env = Env::stdlib().with_optional_support(false);
        let missing: Vec<&str> = STANDARD_FUNCTIONS
            .iter()
            .copied()
            .filter(|f| !f.starts_with('_') && !f.starts_with('@') && *f != "-_" && *f != "!_")
            .filter(|f| env.function(f).is_none())
            .collect();
        assert!(
            missing.is_empty(),
            "not declared by the interpreter: {missing:?}"
        );
    }

    #[test]
    fn helpers_register_without_conflicts() {
        assert!(Engine::new(Limits::default(), &["a+".to_owned()]).is_ok());
    }

    #[test]
    fn line_columns() {
        assert_eq!(line_col("ab\ncd", 0), (1, 1));
        assert_eq!(line_col("ab\ncd", 4), (2, 2));
    }
}
