//! Against the running local Superfluid (skipped when absent): the context check against the
//! server's real token counts.

mod common;

use common::*;
use sfd_connectors::NetworkMode;
use sfd_contracts::Classification;
use sfd_inference::gateway::CallOptions;
use sfd_inference::{AttemptOutcome, GenerateRequest, Ineligible, Priority};
use std::time::Duration;

#[tokio::test]
async fn live_context_check_uses_exact_counts() {
    let up = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect("127.0.0.1:8453"),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    if !up {
        println!("SKIPPED: nothing listens on 127.0.0.1:8453 (no local Superfluid running)");
        return;
    }
    if !local_superfluid_serves(&["basecompute/Qwen3-8B"]).await {
        println!("SKIPPED: the running server does not serve basecompute/Qwen3-8B");
        return;
    }
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![8453];
    let yaml = "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:8453\n    trust_zone: local\n    enabled: true\n    timeout: 300s\n    models:\n      basecompute/Qwen3-8B: {reasoning: off}\nroles:\n  r:\n    primary: {provider: local, model: basecompute/Qwen3-8B}\n";
    let Ok(gw) = env.try_gateway(yaml, vec![]).await else {
        println!("SKIPPED: the running server does not serve basecompute/Qwen3-8B");
        return;
    };
    let opts = || CallOptions::new(tenant(), "r", Priority::Background);
    // ~88 KB of English prose: the estimate (~29k tokens) exceeds the 26624-token window, the real
    // count (~16k) does not; the request must be sent.
    let prose = "The host transferred an unusual volume of data to a destination that had not been seen before, outside business hours, and no approved change explains the activity. ".repeat(540);
    let c = gw
        .generate(
            opts(),
            GenerateRequest::new(8).user(vec![ev_part(&prose, Classification::Internal, 1)]),
        )
        .await
        .unwrap_or_else(|e| panic!("{e} {:?}", e.attempts()));
    println!(
        "VERIFIED: {} bytes of prose (estimate {} tokens) sent; server counted {} prompt tokens",
        prose.len(),
        prose.len().div_ceil(3),
        c.output.usage.map_or(0, |u| u.input_tokens)
    );
    // 70k digits are 70k tokens (one per digit): the byte estimate (~23k) under-counts and passes,
    // so the server's own typed refusal is the backstop; nothing is generated or charged.
    let digits: String = (0..70_000)
        .map(|i| if i % 9 == 8 { ' ' } else { '7' })
        .collect();
    let err = gw
        .generate(
            opts(),
            GenerateRequest::new(8).user(vec![ev_part(&digits, Classification::Internal, 1)]),
        )
        .await
        .unwrap_err();
    match &err.attempts()[0].outcome {
        AttemptOutcome::Ineligible {
            reason: Ineligible::ContextTooSmall { needed, limit },
        } => {
            println!(
                "VERIFIED: 70000 digit characters refused before generation: needs {needed}, window {limit}"
            );
        }
        AttemptOutcome::Failed {
            error: sfd_inference::provider::ErrorKind::ContextLength,
            ..
        } => {
            let a = &err.attempts()[0];
            assert_eq!(a.estimated_cost, Some(sfd_contracts::UsdMicros(0)));
            println!(
                "VERIFIED: 70000 digit characters passed the byte estimate and were refused by the server as context_length_exceeded (typed, not charged)"
            );
        }
        o => panic!("{o:?}"),
    }
}
