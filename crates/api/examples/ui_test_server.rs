//! A fast, deterministic API server for the dashboard's end-to-end tests: the real API on loopback
//! with the in-memory fake control plane, a temporary store and a seed scenario.

use std::sync::Arc;

use sfd_api::fixtures::{SeedUser, seed_analysis, seed_scenario};
use sfd_api::testing::FakeControlPlane;
use sfd_api::{ApiConfig, ApiServer, PasswordParams, Rate, RateLimitConfig};
use sfd_contracts::{SharedClock, SystemClock, TenantId};
use sfd_state::{Role, Store};

fn parse_role(flag: &str, v: &str, allowed: &[Role]) -> Result<Role, String> {
    let r = match v {
        "viewer" => Role::Viewer,
        "operator" => Role::Operator,
        "administrator" | "admin" => Role::Administrator,
        _ => return Err(format!("{flag}: unknown role {v}")),
    };
    if allowed.contains(&r) {
        Ok(r)
    } else {
        Err(format!("{flag} cannot be {v}"))
    }
}

fn parse_cred(s: &str) -> Option<(String, String)> {
    let (u, p) = s.split_once(':')?;
    Some((u.to_owned(), p.to_owned()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut port = 7878u16;
    let mut tail_rate = std::env::var("SFD_UI_TAIL_RATE").unwrap_or_else(|_| "moderate".into());
    let mut tail_role = std::env::var("SFD_UI_TAIL_ROLE").unwrap_or_else(|_| "operator".into());
    let mut approval_role =
        std::env::var("SFD_UI_APPROVAL_ROLE").unwrap_or_else(|_| "administrator".into());
    let mut creds: Vec<(Role, Option<String>)> = vec![
        (Role::Administrator, std::env::var("SFD_UI_ADMIN").ok()),
        (Role::Operator, std::env::var("SFD_UI_OPERATOR").ok()),
        (Role::Viewer, std::env::var("SFD_UI_VIEWER").ok()),
    ];
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--port" => port = v.parse()?,
            "--admin" => creds[0].1 = Some(v),
            "--operator" => creds[1].1 = Some(v),
            "--viewer" => creds[2].1 = Some(v),
            "--tail-rate" => tail_rate = v,
            "--tail-role" => tail_role = v,
            "--approval-role" => approval_role = v,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let tail_role = parse_role(
        "--tail-role",
        &tail_role,
        &[Role::Viewer, Role::Operator, Role::Administrator],
    )?;
    let approval_role = parse_role(
        "--approval-role",
        &approval_role,
        &[Role::Operator, Role::Administrator],
    )?;
    let mut users = Vec::new();
    for (role, c) in creds {
        let Some(c) = c else {
            return Err(format!("missing credentials for {}", role.as_str()).into());
        };
        let (username, password) = parse_cred(&c).ok_or("credentials are user:password")?;
        users.push(SeedUser {
            username,
            password,
            role,
        });
    }

    let tenant = TenantId::new("tenant_ui")?;
    let clock: SharedClock = Arc::new(SystemClock);
    let store = Store::open_temporary(clock).await?;
    let fake = FakeControlPlane::new(store.clone(), tenant.clone());
    let summary = seed_scenario(&store, &fake, &tenant, &users).await?;
    let rate: u64 = match tail_rate.as_str() {
        "quiet" => 2,
        "moderate" => 50,
        "flood" => 20_000,
        n => n
            .parse()
            .map_err(|_| "--tail-rate is quiet, moderate, flood or a number")?,
    };
    fake.set_tail_rate(rate);
    let analysis = sfd_api::testing::FakeAnalysisPlane::new(store.clone(), tenant.clone());
    let analysis_summary = seed_analysis(&store, &analysis, &tenant).await?;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let mut config = ApiConfig::new(tenant);
    config.listen = listener.local_addr()?;
    config.password = PasswordParams::insecure_for_tests();
    config.tail.role = tail_role;
    let setup_token = sfd_api::SetupToken::generate();
    config.setup_token = Some(setup_token.clone());
    config.approval_role = approval_role;
    let generous = Rate::new(100_000, 100_000);
    config.rate_limits = RateLimitConfig {
        per_ip: generous,
        per_identity: generous,
        auth_per_ip: generous,
        auth_per_username: generous,
        expensive_per_identity: generous,
        max_keys: 10_000,
    };
    let server = ApiServer::new(config, store, Arc::new(fake))?.with_analysis(Arc::new(analysis));
    println!(
        "{}",
        serde_json::json!({
            "base_url": format!("http://{}", listener.local_addr()?),
            "assets": server.assets_description(),
            "seed": summary,
            "analysis": analysis_summary,
            "tail_rate_per_second": rate,
            "tail_role": tail_role.as_str(),
            "approval_role": approval_role.as_str(),
            "setup_token": setup_token.reveal(),
        })
    );
    let shutdown = tokio_util::sync::CancellationToken::new();
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    server.serve(listener, shutdown).await?;
    Ok(())
}
