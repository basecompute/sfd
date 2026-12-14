//! Optional real smoke test.

mod common;

use common::*;
use serde_json::{Value, json};
use sfd_connectors::NetworkMode;
use sfd_contracts::Classification;
use sfd_inference::content::OutputSchema;
use sfd_inference::gateway::CallOptions;
use sfd_inference::{GenerateRequest, InferenceConfig, InferenceGateway, Priority};
use std::time::Duration;

#[tokio::test]
async fn superfluid_smoke() {
    let listing = async {
        let resp = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .ok()?
            .get("http://127.0.0.1:8453/v1/models")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        serde_json::from_slice::<Value>(&resp.bytes().await.ok()?).ok()
    };
    let Some(listing) = tokio::time::timeout(Duration::from_secs(5), listing)
        .await
        .ok()
        .flatten()
    else {
        println!(
            "SKIPPED: nothing answers GET http://127.0.0.1:8453/v1/models (no local Superfluid running)"
        );
        return;
    };
    let models = listing["data"].as_array().cloned().unwrap_or_default();
    let pick = models
        .iter()
        .filter(|m| m["loaded"] == json!(true))
        .chain(models.iter())
        .find(|m| {
            m["id"].is_string() && m["capabilities"]["workload"]["generation"] != json!(false)
        })
        .and_then(|m| m["id"].as_str().map(str::to_owned));
    let Some(model) = pick else {
        println!("SKIPPED: Superfluid answered but lists no generation-capable model");
        return;
    };
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![8453];
    let yaml = format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:8453\n    trust_zone: local\n    enabled: true\n    timeout: 120s\nroles:\n  smoke:\n    primary: {{provider: local, model: {}}}\n    requires: [generation, structured-output]\n",
        serde_json::to_string(&model).unwrap()
    );
    let (gw, report) = InferenceGateway::builder(env.deps())
        .build(InferenceConfig::from_yaml(&yaml).unwrap(), rev("smoke"))
        .await
        .expect("activation against the running Superfluid failed");
    println!(
        "VERIFIED: /v1/models discovery for {model}: {:?}",
        report.routes[0].capabilities
    );
    let schema = OutputSchema::new(
        "answer",
        json!({"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"], "additionalProperties": false}),
        Classification::Public,
    )
    .unwrap();
    let req = GenerateRequest::new(64)
        .user(vec![prompt(
            "Reply with a JSON object whose `answer` is the word ok.",
        )])
        .structured_output(schema);
    match gw
        .generate(
            CallOptions::new(tenant(), "smoke", Priority::Interactive),
            req,
        )
        .await
    {
        Ok(c) => println!(
            "VERIFIED: structured-output generation on {model} (reported model {:?}, finish {:?}, usage {:?}, latency {:?}): {}",
            c.output.model_reported,
            c.output.finish,
            c.output.usage,
            c.output.latency,
            c.output
                .structured
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_default()
        ),
        Err(e) => panic!(
            "structured generation against the running Superfluid failed: {e} {:?}",
            e.attempts()
        ),
    }
}
