//! Egress widening, decided in one place for every route that can activate a configuration revision
//! (configuration writes, rollback, egress policy, inference writes).

use serde_json::{Value, json};

use crate::analysis::EgressWidening;
use crate::control::{ConfigDiffEntry, DiffOp, EgressPolicyView, EgressProposal};
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::handlers::control;
use crate::state::AppState;

fn egress_of(doc: &Value) -> (String, Vec<Value>) {
    let mode = doc
        .pointer("/runtime/network_mode")
        .or_else(|| doc.pointer("/egress/network_mode"))
        .or_else(|| doc.get("network_mode"))
        .and_then(Value::as_str)
        .unwrap_or("local-only")
        .to_owned();
    let allow = doc
        .pointer("/egress/allow")
        .or_else(|| doc.get("allow"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    (mode, allow)
}

/// Every widening from document `before` to document `after` (API detector).
pub fn detect(before: &Value, after: &Value) -> Vec<EgressWidening> {
    let (bm, ba) = egress_of(before);
    let (am, aa) = egress_of(after);
    let mut out = crate::egress::widening(
        &EgressPolicyView {
            revision: None,
            network_mode: bm,
            allow: ba,
        },
        &EgressProposal {
            base_revision: None,
            network_mode: am,
            allow: aa,
        },
    );
    let empty = json!({});
    out.extend(crate::analysis::egress_widening(
        before.get("inference").unwrap_or(&empty),
        after.get("inference").unwrap_or(&empty),
    ));
    out
}

/// `before` with a runtime-reported diff applied (JSON pointers into the document).
pub fn apply_diff(before: &Value, changes: &[ConfigDiffEntry]) -> Value {
    let mut doc = before.clone();
    for c in changes {
        let parts: Vec<String> = c
            .path
            .split('/')
            .skip(1)
            .map(|p| p.replace("~1", "/").replace("~0", "~"))
            .collect();
        if parts.is_empty() {
            if let Some(a) = &c.after {
                doc = a.clone();
            }
            continue;
        }
        set_path(&mut doc, &parts, c.op, c.after.as_ref());
    }
    doc
}

fn set_path(v: &mut Value, parts: &[String], op: DiffOp, after: Option<&Value>) {
    let Some((head, rest)) = parts.split_first() else {
        return;
    };
    if v.is_null() {
        *v = json!({});
    }
    if rest.is_empty() {
        let value = after.cloned().unwrap_or(Value::Null);
        match v {
            Value::Object(m) => {
                if op == DiffOp::Removed {
                    m.remove(head);
                } else {
                    m.insert(head.clone(), value);
                }
            }
            Value::Array(a) => {
                if let Ok(i) = head.parse::<usize>() {
                    match op {
                        DiffOp::Removed if i < a.len() => {
                            a.remove(i);
                        }
                        DiffOp::Added if i >= a.len() => a.push(value),
                        _ if i < a.len() => a[i] = value,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        return;
    }
    match v {
        Value::Object(m) => set_path(
            m.entry(head.clone()).or_insert(Value::Null),
            rest,
            op,
            after,
        ),
        Value::Array(a) => {
            if let Some(x) = head.parse::<usize>().ok().and_then(|i| a.get_mut(i)) {
                set_path(x, rest, op, after);
            }
        }
        _ => {}
    }
}

pub async fn analyse(
    state: &AppState,
    before: &Value,
    after: &Value,
) -> ApiResult<Vec<EgressWidening>> {
    match control(state, state.control.widening(before, after)).await? {
        Some(runtime) => Ok(runtime),
        None => Ok(detect(before, after)),
    }
}

/// With any item and no confirmation: 409 `egress_confirmation_required` naming them.
pub fn require(items: &[EgressWidening], confirmed: bool) -> ApiResult<()> {
    if !items.is_empty() && !confirmed {
        let mut e = ApiError::conflict(
            ErrorCode::EgressConfirmationRequired,
            "this change widens egress; repeat it with confirm_egress_widening: true",
        );
        e.egress_widening = Some(items.to_vec());
        return Err(e);
    }
    Ok(())
}

/// [`analyse`] then [`require`].
pub async fn check(
    state: &AppState,
    before: &Value,
    after: &Value,
    confirmed: bool,
) -> ApiResult<Vec<EgressWidening>> {
    let items = analyse(state, before, after).await?;
    require(&items, confirmed)?;
    Ok(items)
}

/// The committed configuration document (`{}` before the first revision).
pub async fn current_document(state: &AppState) -> ApiResult<Value> {
    let mut db = state.store.read().await?;
    Ok(sfd_state::ConfigRevisions::current(&mut db, state.tenant())
        .await?
        .map(|r| r.document)
        .unwrap_or_else(|| json!({})))
}

pub async fn base_document(state: &AppState, base: Option<u64>) -> ApiResult<Value> {
    let mut db = state.store.read().await?;
    let current = sfd_state::ConfigRevisions::current(&mut db, state.tenant()).await?;
    let current_rev = current.as_ref().map(|r| r.summary.revision);
    if current_rev != base {
        return Err(crate::handlers::control_error(
            crate::control::ControlError::Conflict {
                current: current_rev,
            },
        ));
    }
    Ok(current.map(|r| r.document).unwrap_or_else(|| json!({})))
}

/// Records an applied widening (`config.egress_widened`) once the revision is committed.
pub async fn audit(
    state: &AppState,
    actor: &str,
    via: &str,
    revision: Option<u64>,
    request_id: Option<String>,
    items: &[EgressWidening],
) {
    if items.is_empty() {
        return;
    }
    let detail = json!({
        "revision": revision,
        "via": via,
        "widening": items,
        "request_id": request_id,
    });
    if let Err(e) = crate::audit::append(
        state,
        actor,
        "config.egress_widened",
        "config/egress",
        detail,
    )
    .await
    {
        tracing::error!(target: "sfd_api", error = %e, "egress widening audit failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runtime_diff_reconstructs_the_document_for_the_shared_check() {
        let before = json!({"egress": {"network_mode": "local-only", "allow": [{"host": "a.test", "class": "private"}]}});
        let changes = vec![
            ConfigDiffEntry {
                path: "/egress/network_mode".into(),
                op: DiffOp::Changed,
                before: Some(json!("local-only")),
                after: Some(json!("external")),
            },
            ConfigDiffEntry {
                path: "/egress/allow/1".into(),
                op: DiffOp::Added,
                before: None,
                after: Some(json!({"host": "b.test", "class": "public"})),
            },
        ];
        let after = apply_diff(&before, &changes);
        assert_eq!(after["egress"]["allow"][1]["host"], "b.test");
        let kinds: Vec<String> = detect(&before, &after)
            .into_iter()
            .map(|w| w.kind)
            .collect();
        assert!(
            kinds.contains(&"network_mode_external".to_owned()),
            "{kinds:?}"
        );
        assert!(kinds.contains(&"rule_added".to_owned()), "{kinds:?}");
    }
}
