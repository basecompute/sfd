//! Helper functions available to rule conditions, in addition to the CEL standard library.

use cel::common::types::{
    CelBool, CelDouble, CelInt, CelList, CelMap, CelNull, CelString, CelUInt, Kind,
};
use cel::common::types::{CelBytes, Type};
use cel::common::value::{CowVal, StaticVal, Val};
use cel::{ExecutionError, FunctionContext};
use std::any::Any;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Names of the helpers, as callable from conditions.
pub const HELPERS: &[&str] = &[
    "lookup",
    "has_path",
    "ip_in_cidr",
    "is_ip",
    "lower",
    "upper",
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

pub const DET_RANGE: &str = "@sfd_det_range";

pub const METER_FN: &str = "@sfd_m";
pub const METER_SHALLOW_FN: &str = "@sfd_ms";
/// Name of the per-event variable holding the cost meter.
pub const METER_VAR: &str = "@sfd_meter";

/// The cost meter of one evaluation.
#[derive(Debug, Clone, Default)]
pub(crate) struct Meter(Arc<MeterState>);

#[derive(Debug, Default)]
struct MeterState {
    spent: AtomicU64,
    limit: AtomicU64,
    exhausted: AtomicBool,
}

static METER_TYPE: Type = Type::new_unspecified_type("sfd.meter");

impl Val for Meter {
    fn get_type(&self) -> &Type {
        &METER_TYPE
    }
    fn cel_type() -> &'static Type {
        &METER_TYPE
    }
    fn equals(&self, _other: &dyn Val) -> bool {
        false
    }
    fn clone_as_boxed<'v>(&self) -> Box<dyn Val + 'v> {
        Box::new(self.clone())
    }
    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

impl StaticVal for Meter {}

impl Meter {
    pub fn reset(&self, limit: u64) {
        self.0.spent.store(0, Ordering::Relaxed);
        self.0.limit.store(limit, Ordering::Relaxed);
        self.0.exhausted.store(false, Ordering::Relaxed);
    }

    pub fn spent(&self) -> u64 {
        self.0.spent.load(Ordering::Relaxed)
    }

    pub fn exhausted(&self) -> bool {
        self.0.exhausted.load(Ordering::Relaxed)
    }

    fn remaining(&self) -> u64 {
        self.0
            .limit
            .load(Ordering::Relaxed)
            .saturating_sub(self.spent())
    }

    /// Charges `units`; fails (and stays failed) once the limit is passed.
    pub fn charge(&self, units: u64) -> Result<(), ExecutionError> {
        if self.exhausted() {
            return Err(budget_error());
        }
        let limit = self.0.limit.load(Ordering::Relaxed);
        let spent = self.spent().saturating_add(units);
        self.0
            .spent
            .store(spent.min(limit.saturating_add(1)), Ordering::Relaxed);
        if spent > limit {
            self.0.exhausted.store(true, Ordering::Relaxed);
            return Err(budget_error());
        }
        Ok(())
    }
}

fn budget_error() -> ExecutionError {
    ExecutionError::function_error("cost budget", "evaluation cost budget exhausted")
}

fn charge(f: &FunctionContext<'_, '_>, units: u64) -> Result<(), ExecutionError> {
    match f.ptx.get_variable(METER_VAR) {
        Some(m) => match m.downcast_ref::<Meter>() {
            Some(m) => m.charge(units),
            None => Ok(()),
        },
        None => Ok(()),
    }
}

fn deep_size(v: &dyn Val, cap: u64, shallow: bool) -> u64 {
    let mut total = 0u64;
    let mut stack: Vec<&dyn Val> = vec![v];
    while let Some(v) = stack.pop() {
        total = total.saturating_add(8);
        if let Some(s) = v.downcast_ref::<CelString>() {
            total = total.saturating_add(s.inner().len() as u64);
        } else if let Some(b) = v.downcast_ref::<CelBytes>() {
            total = total.saturating_add(b.inner().len() as u64);
        } else if let Some(l) = v.downcast_ref::<CelList>() {
            if shallow {
                total = total.saturating_add(l.inner().len() as u64);
            } else {
                stack.extend(l.inner().iter().map(|b| b.as_ref() as &dyn Val));
            }
        } else if let Some(m) = v.downcast_ref::<CelMap>() {
            if shallow {
                total = total.saturating_add(m.inner().len() as u64);
            } else {
                for (k, val) in m.inner() {
                    stack.push(k.inner());
                    stack.push(val.as_ref());
                }
            }
        }
        if total > cap {
            break;
        }
    }
    total
}

fn meter_pass<'c, 'k>(f: &mut FunctionContext<'c, 'k>, shallow: bool) -> R<'c, 'k> {
    let cap = match f.ptx.get_variable(METER_VAR) {
        Some(m) => m.downcast_ref::<Meter>().map(Meter::remaining),
        None => None,
    };
    if let Some(cap) = cap {
        let units = 1 + deep_size(arg(f, 0), cap, shallow);
        charge(f, units)?;
    }
    if f.this.is_none()
        && f.args.len() == 1
        && let Some(v) = f.args.pop()
    {
        return Ok(v);
    }
    Ok(arg_cow(f, 0))
}

pub(crate) type HelperFn = Box<
    dyn for<'c, 'k> Fn(&mut FunctionContext<'c, 'k>) -> Result<CowVal<'c, 'k>, ExecutionError>
        + Send
        + Sync,
>;

type R<'c, 'k> = Result<CowVal<'c, 'k>, ExecutionError>;

/// All helpers, with the precompiled regular expressions `matches` may use.
pub(crate) fn helpers(
    regexes: Arc<BTreeMap<String, crate::engine::CompiledRegex>>,
) -> Vec<(&'static str, HelperFn)> {
    let re = regexes;
    vec![
        ("lookup", Box::new(lookup) as HelperFn),
        ("has_path", Box::new(has_path)),
        ("ip_in_cidr", Box::new(ip_in_cidr)),
        ("is_ip", Box::new(is_ip)),
        (
            "lower",
            Box::new(|f| str_map(f, "lower", |s| s.to_lowercase())),
        ),
        (
            "upper",
            Box::new(|f| str_map(f, "upper", |s| s.to_uppercase())),
        ),
        (
            "icontains",
            Box::new(|f| str_pred(f, "icontains", |a, b| fold(a).contains(&fold(b)))),
        ),
        (
            "istarts_with",
            Box::new(|f| str_pred(f, "istarts_with", |a, b| fold(a).starts_with(&fold(b)))),
        ),
        (
            "iends_with",
            Box::new(|f| str_pred(f, "iends_with", |a, b| fold(a).ends_with(&fold(b)))),
        ),
        (
            "iequals",
            Box::new(|f| str_pred(f, "iequals", |a, b| fold(a) == fold(b))),
        ),
        ("wildcard", Box::new(|f| wildcard_fn(f, "wildcard", true))),
        (
            "iwildcard",
            Box::new(|f| wildcard_fn(f, "iwildcard", false)),
        ),
        ("iin", Box::new(iin)),
        ("any_in", Box::new(any_in)),
        ("matches", Box::new(move |f| matches(f, &re))),
        ("sigma_match", Box::new(sigma_match)),
        ("sigma_cmp", Box::new(sigma_cmp)),
        (DET_RANGE, Box::new(det_range)),
        (METER_FN, Box::new(|f| meter_pass(f, false))),
        (METER_SHALLOW_FN, Box::new(|f| meter_pass(f, true))),
    ]
}

fn argc(f: &FunctionContext<'_, '_>) -> usize {
    f.args.len() + usize::from(f.this.is_some())
}

fn arg<'a, 'c, 'k>(f: &'a FunctionContext<'c, 'k>, i: usize) -> &'a (dyn Val + 'k) {
    match (&f.this, i) {
        (Some(t), 0) => t.as_ref(),
        (Some(_), i) => f.args[i - 1].as_ref(),
        (None, i) => f.args[i].as_ref(),
    }
}

fn arg_cow<'c, 'k>(f: &FunctionContext<'c, 'k>, i: usize) -> CowVal<'c, 'k> {
    let c = match (&f.this, i) {
        (Some(t), 0) => t,
        (Some(_), i) => &f.args[i - 1],
        (None, i) => &f.args[i],
    };
    match c {
        CowVal::Borrowed(r) => CowVal::Borrowed(*r),
        CowVal::Owned(b) => CowVal::Owned(b.clone_as_boxed()),
    }
}

fn arity(f: &FunctionContext<'_, '_>, name: &str, allowed: &[usize]) -> Result<(), ExecutionError> {
    let n = argc(f);
    if allowed.contains(&n) {
        Ok(())
    } else {
        Err(ExecutionError::function_error(
            name,
            format!("expected {allowed:?} arguments, got {n}"),
        ))
    }
}

fn type_err(name: &str, what: &str, v: &dyn Val) -> ExecutionError {
    ExecutionError::UnexpectedType {
        got: v.get_type().name().to_string(),
        want: format!("{what} (in {name})"),
    }
}

fn as_str(v: &dyn Val) -> Option<&str> {
    v.downcast_ref::<CelString>().map(|s| s.inner())
}

fn kind(v: &dyn Val) -> Kind {
    v.get_type().kind()
}

fn boolean<'c, 'k>(b: bool) -> R<'c, 'k> {
    Ok(CowVal::owned(CelBool::from(b)))
}

fn null<'c, 'k>() -> R<'c, 'k> {
    Ok(CowVal::owned(CelNull))
}

fn list_elems<'a, 'k>(v: &'a (dyn Val + 'k)) -> Option<&'a [Box<dyn Val + 'k>]> {
    v.downcast_ref::<CelList>().map(|l| l.inner())
}

fn fold(s: &str) -> String {
    s.to_lowercase()
}

fn path_of(
    f: &FunctionContext<'_, '_>,
    name: &str,
    i: usize,
) -> Result<Vec<String>, ExecutionError> {
    let p = arg(f, i);
    if let Some(s) = as_str(p) {
        if s.is_empty() || s.split('.').any(str::is_empty) {
            return Err(ExecutionError::function_error(
                name,
                format!("invalid path {s:?}"),
            ));
        }
        return Ok(s.split('.').map(str::to_owned).collect());
    }
    if let Some(items) = list_elems(p) {
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            match as_str(it.as_ref()) {
                Some(s) => out.push(s.to_owned()),
                None => return Err(type_err(name, "list of strings", it.as_ref())),
            }
        }
        if out.is_empty() {
            return Err(ExecutionError::function_error(name, "empty path"));
        }
        return Ok(out);
    }
    Err(type_err(name, "string or list of strings", p))
}

fn map_get<'b, 'v>(m: &'b (dyn Val + 'v), key: &str) -> Option<CowVal<'b, 'v>> {
    if kind(m) != Kind::Map {
        return None;
    }
    m.as_indexer()?.get(&CelString::from(key)).ok()
}

fn navigate<'b, 'v>(root: CowVal<'b, 'v>, path: &[String]) -> Option<CowVal<'b, 'v>> {
    let mut cur = root;
    for seg in path {
        cur = match cur {
            CowVal::Borrowed(r) => map_get(r, seg)?,
            CowVal::Owned(b) => CowVal::Owned(map_get(b.as_ref(), seg)?.into_owned()),
        };
    }
    Some(cur)
}

fn lookup<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "lookup", &[2, 3])?;
    let path = path_of(f, "lookup", 1)?;
    match navigate(arg_cow(f, 0), &path) {
        Some(v) => Ok(v),
        None if argc(f) == 3 => Ok(arg_cow(f, 2)),
        None => null(),
    }
}

fn has_path<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "has_path", &[2])?;
    let path = path_of(f, "has_path", 1)?;
    boolean(navigate(arg_cow(f, 0), &path).is_some())
}

/// An IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `addr/prefix`, or a bare address (a host network).
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .parse()
            .map_err(|_| format!("invalid CIDR {s:?}: bad address"))?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => {
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid CIDR {s:?}: bad prefix length"));
                }
                let n: u8 = p
                    .parse()
                    .map_err(|_| format!("invalid CIDR {s:?}: bad prefix length"))?;
                if n > max {
                    return Err(format!("invalid CIDR {s:?}: prefix longer than {max}"));
                }
                n
            }
        };
        Ok(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

fn cidrs_of(f: &FunctionContext<'_, '_>, i: usize) -> Result<Vec<Cidr>, ExecutionError> {
    let v = arg(f, i);
    let one = |v: &dyn Val| -> Result<Cidr, ExecutionError> {
        let s = as_str(v).ok_or_else(|| type_err("ip_in_cidr", "CIDR string", v))?;
        Cidr::parse(s).map_err(|e| ExecutionError::function_error("ip_in_cidr", e))
    };
    match list_elems(v) {
        Some(items) => items.iter().map(|it| one(it.as_ref())).collect(),
        None => Ok(vec![one(v)?]),
    }
}

fn ip_in_cidr<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "ip_in_cidr", &[2])?;
    let cidrs = cidrs_of(f, 1)?;
    let ips = list_elems(arg(f, 0)).map_or(1, <[_]>::len) as u64;
    charge(
        f,
        16u64
            .saturating_mul(ips)
            .saturating_mul(cidrs.len() as u64 + 1),
    )?;
    let test = |v: &dyn Val| {
        as_str(v)
            .and_then(parse_ip)
            .is_some_and(|ip| cidrs.iter().any(|c| c.contains(ip)))
    };
    let v = arg(f, 0);
    let hit = match list_elems(v) {
        Some(items) => items.iter().any(|it| test(it.as_ref())),
        None => test(v),
    };
    boolean(hit)
}

fn is_ip<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "is_ip", &[1])?;
    boolean(as_str(arg(f, 0)).and_then(parse_ip).is_some())
}

fn str_map<'c, 'k>(
    f: &mut FunctionContext<'c, 'k>,
    name: &str,
    op: fn(&str) -> String,
) -> R<'c, 'k> {
    arity(f, name, &[1])?;
    let v = arg(f, 0);
    let s = as_str(v).ok_or_else(|| type_err(name, "string", v))?;
    Ok(CowVal::owned(CelString::from(op(s))))
}

fn str_pred<'c, 'k>(
    f: &mut FunctionContext<'c, 'k>,
    name: &str,
    op: impl Fn(&str, &str) -> bool,
) -> R<'c, 'k> {
    arity(f, name, &[2])?;
    let (a, b) = (arg(f, 0), arg(f, 1));
    let sa = as_str(a).ok_or_else(|| type_err(name, "string", a))?;
    let sb = as_str(b).ok_or_else(|| type_err(name, "string", b))?;
    boolean(op(sa, sb))
}

fn wildcard_fn<'c, 'k>(f: &mut FunctionContext<'c, 'k>, name: &str, cased: bool) -> R<'c, 'k> {
    arity(f, name, &[2])?;
    let (a, b) = (arg(f, 0), arg(f, 1));
    let s = as_str(a).ok_or_else(|| type_err(name, "string", a))?;
    let p = as_str(b).ok_or_else(|| type_err(name, "string", b))?;
    let w = Wildcard::parse(p, cased);
    charge(f, w.cost(s.len()))?;
    boolean(w.matches(s))
}

fn iin<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "iin", &[2])?;
    let (a, b) = (arg(f, 0), arg(f, 1));
    let s = as_str(a).ok_or_else(|| type_err("iin", "string", a))?;
    let items = list_elems(b).ok_or_else(|| type_err("iin", "list", b))?;
    let s = fold(s);
    boolean(
        items
            .iter()
            .filter_map(|it| as_str(it.as_ref()))
            .any(|e| fold(e) == s),
    )
}

#[derive(Hash, PartialEq, Eq)]
enum ScalarKey {
    Str(String),
    Int(i128),
    Float(u64),
    Bool(bool),
    Null,
}

fn scalar_key(v: &dyn Val) -> Option<ScalarKey> {
    if let Some(s) = as_str(v) {
        return Some(ScalarKey::Str(s.to_owned()));
    }
    if let Some(i) = v.downcast_ref::<CelInt>() {
        return Some(ScalarKey::Int(i128::from(*i.inner())));
    }
    if let Some(u) = v.downcast_ref::<CelUInt>() {
        return Some(ScalarKey::Int(i128::from(*u.inner())));
    }
    if let Some(d) = v.downcast_ref::<CelDouble>() {
        let d = *d.inner();
        if d.is_finite() && d.fract() == 0.0 && d.abs() < 1e30 {
            return Some(ScalarKey::Int(d as i128));
        }
        return Some(ScalarKey::Float(d.to_bits()));
    }
    if let Some(b) = v.downcast_ref::<CelBool>() {
        return Some(ScalarKey::Bool(*b.inner()));
    }
    if kind(v) == Kind::NullType {
        return Some(ScalarKey::Null);
    }
    None
}

fn any_in<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "any_in", &[2])?;
    let (a, b) = (arg(f, 0), arg(f, 1));
    let la = list_elems(a).ok_or_else(|| type_err("any_in", "list", a))?;
    let lb = list_elems(b).ok_or_else(|| type_err("any_in", "list", b))?;
    let set: HashSet<ScalarKey> = lb.iter().filter_map(|v| scalar_key(v.as_ref())).collect();
    boolean(
        la.iter()
            .filter_map(|v| scalar_key(v.as_ref()))
            .any(|k| set.contains(&k)),
    )
}

fn matches<'c, 'k>(
    f: &mut FunctionContext<'c, 'k>,
    regexes: &BTreeMap<String, crate::engine::CompiledRegex>,
) -> R<'c, 'k> {
    arity(f, "matches", &[2])?;
    let (a, b) = (arg(f, 0), arg(f, 1));
    let s = as_str(a).ok_or_else(|| type_err("matches", "string", a))?;
    let p = as_str(b).ok_or_else(|| type_err("matches", "string", b))?;
    charge(f, 4 * (s.len() as u64 + 1))?;
    let re = regexes.get(p).ok_or_else(|| {
        ExecutionError::function_error("matches", "pattern was not compiled at load time")
    })?;
    boolean(re.is_match(s))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WTok {
    Lit(char),
    Star,
    One,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wildcard {
    toks: Vec<WTok>,
    cased: bool,
}

impl Wildcard {
    pub fn parse(p: &str, cased: bool) -> Wildcard {
        let mut toks = Vec::with_capacity(p.len());
        let mut it = p.chars();
        while let Some(c) = it.next() {
            match c {
                '*' => {
                    if toks.last() != Some(&WTok::Star) {
                        toks.push(WTok::Star);
                    }
                }
                '?' => toks.push(WTok::One),
                '\\' => toks.push(WTok::Lit(it.next().unwrap_or('\\'))),
                c => toks.push(WTok::Lit(c)),
            }
        }
        if !cased {
            toks = toks
                .into_iter()
                .flat_map(|t| match t {
                    WTok::Lit(c) => c.to_lowercase().map(WTok::Lit).collect::<Vec<_>>(),
                    t => vec![t],
                })
                .collect();
        }
        Wildcard { toks, cased }
    }

    pub fn cost(&self, len: usize) -> u64 {
        let n = self.toks.len();
        let inner = if n > 2 { &self.toks[1..n - 1] } else { &[][..] };
        let simple = !self.toks.contains(&WTok::One) && !inner.contains(&WTok::Star);
        let len = len as u64 + 1;
        if simple {
            2 * len + n as u64
        } else {
            2 * len * (n as u64 + 1)
        }
    }

    pub fn matches(&self, s: &str) -> bool {
        let folded;
        let s = if self.cased {
            s
        } else {
            folded = s.to_lowercase();
            &folded
        };
        let lits = |t: &[WTok]| -> Option<String> {
            t.iter()
                .map(|t| match t {
                    WTok::Lit(c) => Some(*c),
                    _ => None,
                })
                .collect()
        };
        let n = self.toks.len();
        match (self.toks.first(), self.toks.last()) {
            _ if n == 0 => return s.is_empty(),
            _ if n == 1 && self.toks[0] == WTok::Star => return true,
            (Some(WTok::Star), Some(WTok::Star)) if n >= 2 => {
                if let Some(mid) = lits(&self.toks[1..n - 1]) {
                    return s.contains(&mid);
                }
            }
            (Some(WTok::Star), _) => {
                if let Some(suf) = lits(&self.toks[1..]) {
                    return s.ends_with(&suf);
                }
            }
            (_, Some(WTok::Star)) => {
                if let Some(pre) = lits(&self.toks[..n - 1]) {
                    return s.starts_with(&pre);
                }
            }
            _ => {
                if let Some(all) = lits(&self.toks) {
                    return s == all;
                }
            }
        }
        let s: Vec<char> = s.chars().collect();
        let p = &self.toks;
        let (mut si, mut pi) = (0usize, 0usize);
        let mut star: Option<(usize, usize)> = None;
        while si < s.len() {
            match p.get(pi) {
                Some(WTok::Star) => {
                    star = Some((pi, si));
                    pi += 1;
                }
                Some(WTok::One) => {
                    si += 1;
                    pi += 1;
                }
                Some(WTok::Lit(c)) if *c == s[si] => {
                    si += 1;
                    pi += 1;
                }
                _ => match star {
                    Some((sp, ss)) => {
                        pi = sp + 1;
                        si = ss + 1;
                        star = Some((sp, ss + 1));
                    }
                    None => return false,
                },
            }
        }
        p[pi..].iter().all(|t| *t == WTok::Star)
    }

    /// The pattern in this module's syntax, every literal escaped as needed.
    pub fn to_pattern(&self) -> String {
        let mut out = String::new();
        for t in &self.toks {
            match t {
                WTok::Star => out.push('*'),
                WTok::One => out.push('?'),
                WTok::Lit(c) => {
                    if matches!(c, '*' | '?' | '\\') {
                        out.push('\\');
                    }
                    out.push(*c);
                }
            }
        }
        out
    }
}

/// Text of a scalar for Sigma matching, `None` for values Sigma values never match.
fn sigma_text(v: &dyn Val) -> Option<String> {
    if let Some(s) = as_str(v) {
        return Some(s.to_owned());
    }
    if let Some(i) = v.downcast_ref::<CelInt>() {
        return Some(i.inner().to_string());
    }
    if let Some(u) = v.downcast_ref::<CelUInt>() {
        return Some(u.inner().to_string());
    }
    if let Some(b) = v.downcast_ref::<CelBool>() {
        return Some(b.inner().to_string());
    }
    None
}

fn sigma_match<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    arity(f, "sigma_match", &[3])?;
    let (v, p, c) = (arg(f, 0), arg(f, 1), arg(f, 2));
    let p = as_str(p).ok_or_else(|| type_err("sigma_match", "string pattern", p))?;
    let cased = *c
        .downcast_ref::<CelBool>()
        .ok_or_else(|| type_err("sigma_match", "bool", c))?
        .inner();
    let w = Wildcard::parse(p, cased);
    let subject_len = match list_elems(v) {
        Some(items) => items
            .iter()
            .filter_map(|it| as_str(it.as_ref()).map(str::len))
            .sum::<usize>(),
        None => as_str(v).map_or(24, str::len),
    };
    charge(f, w.cost(subject_len))?;
    let hit = match list_elems(v) {
        Some(items) => items
            .iter()
            .filter_map(|it| sigma_text(it.as_ref()))
            .any(|t| w.matches(&t)),
        None => sigma_text(v).is_some_and(|t| w.matches(&t)),
    };
    boolean(hit)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Num {
    I(i128),
    F(f64),
}

fn num_of(v: &dyn Val) -> Option<Num> {
    if let Some(i) = v.downcast_ref::<CelInt>() {
        return Some(Num::I(i128::from(*i.inner())));
    }
    if let Some(u) = v.downcast_ref::<CelUInt>() {
        return Some(Num::I(i128::from(*u.inner())));
    }
    if let Some(d) = v.downcast_ref::<CelDouble>() {
        let d = *d.inner();
        return d.is_finite().then_some(Num::F(d));
    }
    if let Some(s) = as_str(v) {
        let s = s.trim();
        if let Ok(i) = s.parse::<i128>() {
            return Some(Num::I(i));
        }
        if let Ok(d) = s.parse::<f64>() {
            return d.is_finite().then_some(Num::F(d));
        }
    }
    None
}

fn num_cmp(a: Num, b: Num) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Num::I(x), Num::I(y)) => Some(x.cmp(&y)),
        (Num::I(x), Num::F(y)) => (x as f64).partial_cmp(&y),
        (Num::F(x), Num::I(y)) => x.partial_cmp(&(y as f64)),
        (Num::F(x), Num::F(y)) => x.partial_cmp(&y),
    }
}

fn sigma_cmp<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    use std::cmp::Ordering::*;
    arity(f, "sigma_cmp", &[3])?;
    let (v, op, n) = (arg(f, 0), arg(f, 1), arg(f, 2));
    let op = as_str(op).ok_or_else(|| type_err("sigma_cmp", "operator string", op))?;
    let n = match (num_of(n), as_str(n)) {
        (Some(n), None) => n,
        _ => return Err(type_err("sigma_cmp", "number", n)),
    };
    let test = |ord: std::cmp::Ordering| match op {
        "lt" => Ok(ord == Less),
        "lte" => Ok(ord != Greater),
        "gt" => Ok(ord == Greater),
        "gte" => Ok(ord != Less),
        _ => Err(ExecutionError::function_error(
            "sigma_cmp",
            format!("unknown operator {op:?}"),
        )),
    };
    let one = |v: &dyn Val| -> Result<bool, ExecutionError> {
        match num_of(v).and_then(|x| num_cmp(x, n)) {
            Some(ord) => test(ord),
            None => Ok(false),
        }
    };
    let hit = match list_elems(v) {
        Some(items) => {
            let mut hit = false;
            for it in items {
                hit |= one(it.as_ref())?;
            }
            hit
        }
        None => one(v)?,
    };
    boolean(hit)
}

fn key_rank(v: &dyn Val) -> (u8, i128, String) {
    if let Some(b) = v.downcast_ref::<CelBool>() {
        return (0, i128::from(*b.inner()), String::new());
    }
    if let Some(i) = v.downcast_ref::<CelInt>() {
        return (1, i128::from(*i.inner()), String::new());
    }
    if let Some(u) = v.downcast_ref::<CelUInt>() {
        return (2, i128::from(*u.inner()), String::new());
    }
    (3, 0, as_str(v).unwrap_or_default().to_owned())
}

fn det_range<'c, 'k>(f: &mut FunctionContext<'c, 'k>) -> R<'c, 'k> {
    let n = {
        let a = arg(f, 0);
        a.downcast_ref::<CelList>()
            .map(|l| l.inner().len())
            .or_else(|| a.downcast_ref::<CelMap>().map(|m| m.inner().len()))
            .unwrap_or(0) as u64
    };
    charge(f, 1 + n * (1 + u64::from(n.max(2).ilog2())))?;
    let v = if f.this.is_none() && f.args.len() == 1 {
        f.args.pop().unwrap_or_else(|| CowVal::owned(CelNull))
    } else {
        arg_cow(f, 0)
    };
    let Some(m) = v.downcast_ref::<CelMap>() else {
        return Ok(v);
    };
    let mut keys: Vec<Box<dyn Val + 'k>> = m
        .inner()
        .keys()
        .map(|k| k.inner().clone_as_boxed())
        .collect();
    keys.sort_by_key(|k| key_rank(k.as_ref()));
    Ok(CowVal::owned(CelList::from(keys)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_and_membership() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.0.0.1".parse().unwrap()));
        assert!(
            Cidr::parse("10.1.2.3/8")
                .unwrap()
                .contains("10.9.9.9".parse().unwrap())
        );
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("1.2.3.4".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("fe80::1".parse().unwrap()));
        assert!(
            Cidr::parse("1.2.3.4")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        for bad in [
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0/8",
            "x/8",
            "::/129",
            "1.2.3.4/+8",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn wildcards() {
        let m = |p: &str, s: &str, cased: bool| Wildcard::parse(p, cased).matches(s);
        assert!(m("*cmd.exe", r"C:\Windows\System32\CMD.EXE", false));
        assert!(!m("*cmd.exe", r"C:\Windows\System32\CMD.EXE", true));
        assert!(m("a?c", "abc", true));
        assert!(!m("a?c", "abbc", true));
        assert!(m("a*b*c", "axxbyyc", true));
        assert!(!m("a*b*c", "axxbyy", true));
        assert!(m(r"a\*b", "a*b", true));
        assert!(!m(r"a\*b", "axb", true));
        assert!(m(r"a\\b", r"a\b", true));
        assert!(m("", "", true));
        assert!(!m("", "x", true));
        assert!(m("*", "", true));
        assert!(m("**a**", "xay", true));
        assert!(m("*a?", "xab", true));
        assert!(m("*STRASSE*", "die strasse", false));
        let s = "a".repeat(20_000);
        let p = format!("{}b", "*a".repeat(200));
        assert!(!m(&p, &s, true));
        let w = Wildcard::parse(r"x\*y*z?\\", true);
        assert_eq!(Wildcard::parse(&w.to_pattern(), true), w);
    }
}
