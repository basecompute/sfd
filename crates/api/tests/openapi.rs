//! The checked-in OpenAPI document must match the code.

use serde_json::Value;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json");

#[test]
fn checked_in_document_is_current() {
    let doc = sfd_api::openapi::document_json();
    if std::env::var_os("SFD_UPDATE_OPENAPI").is_some() {
        std::fs::write(PATH, &doc).expect("write openapi.json");
        return;
    }
    let on_disk = std::fs::read_to_string(PATH).unwrap_or_default();
    assert!(
        on_disk == doc,
        "crates/api/openapi.json is stale; regenerate it with \
         `SFD_UPDATE_OPENAPI=1 cargo test -p sfd-api --test openapi`"
    );
}

fn refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                if k == "$ref" {
                    out.push(v.as_str().unwrap_or_default().to_owned());
                } else {
                    refs(v, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| refs(v, out)),
        _ => {}
    }
}

#[test]
fn every_reference_resolves() {
    let doc = sfd_api::openapi::document();
    let mut all = Vec::new();
    refs(&doc, &mut all);
    assert!(!all.is_empty());
    for r in all {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected ref {r}"));
        assert!(
            doc["components"]["schemas"].get(name).is_some(),
            "unresolved reference {r}"
        );
    }
}

#[test]
fn every_route_is_documented_with_access_and_errors() {
    let doc = sfd_api::openapi::document();
    let routes = sfd_api::routes::route_table();
    let mut count = 0;
    for r in &routes {
        let op = &doc["paths"][r.path][r.method.as_str().to_ascii_lowercase()];
        assert!(
            op.is_object(),
            "{} {} missing from the document",
            r.method,
            r.path
        );
        assert!(op["x-sfd-access"].is_object());
        assert!(op["operationId"].is_string());
        assert!(op["responses"]["500"].is_object());
        assert!(op["responses"]["429"].is_object());
        if !r.access.is_public() {
            assert!(op["responses"]["401"].is_object(), "{}", r.operation_id);
            assert!(op["responses"]["403"].is_object(), "{}", r.operation_id);
        }
        count += 1;
    }
    let documented: usize = doc["paths"]
        .as_object()
        .unwrap()
        .values()
        .map(|p| p.as_object().unwrap().len())
        .sum();
    assert_eq!(
        documented, count,
        "the document has operations the router does not serve"
    );
    for p in [
        "/v1/investigations",
        "/v1/escalations/{id}/decision",
        "/v1/inference/providers",
    ] {
        assert!(doc["paths"].get(p).is_some(), "{p} must be registered");
    }
    assert!(doc["paths"].get("/v1/replays").is_none());
}

#[test]
fn the_event_tail_declares_no_resume() {
    let doc = sfd_api::openapi::document();
    let op = &doc["paths"]["/v1/events/tail"]["get"];
    let names: Vec<&str> = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(
        !names
            .iter()
            .any(|n| n.eq_ignore_ascii_case("last-event-id") || *n == "cursor"),
        "{names:?}"
    );
    assert!(op["description"].as_str().unwrap().contains("no resume"));
    let stream = &doc["paths"]["/v1/events/stream"]["get"]["parameters"];
    assert!(
        stream
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "Last-Event-ID")
    );
}

#[test]
fn incomplete_reason_schema_lists_every_contract_value() {
    let doc = sfd_api::openapi::document();
    let documented: Vec<&str> = doc["components"]["schemas"]["IncompleteReason"]["enum"]
        .as_array()
        .expect("enum")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let contract: Vec<&str> = sfd_contracts::investigation::IncompleteReason::ALL
        .iter()
        .map(|r| r.as_str())
        .collect();
    assert_eq!(documented, contract);
    assert!(documented.contains(&"swarm_quorum_not_met"));
    assert_eq!(
        doc["components"]["schemas"]["Case"]["properties"]["disposition"]["oneOf"][0]["$ref"],
        "#/components/schemas/CaseDisposition"
    );
}
