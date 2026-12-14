//! Compile-time check: the futures a daemon spawns on a multi-threaded runtime are `Send`
//! (including the higher-ranked form `tokio::spawn` needs).

use chrono::{DateTime, Utc};
use sfd_contracts::TenantId;
use sfd_core::{EntityActivity, EventPipeline};
use sfd_state::WriteTx;
use tokio_util::sync::CancellationToken;

fn spawnable<F: std::future::Future + Send + 'static>(_: F) {}
fn send<F: std::future::Future + Send>(_: F) {}

#[allow(dead_code)]
fn pipeline_futures_are_send(mut p: EventPipeline) {
    spawnable(async move {
        let _ = p.step().await;
        let _ = p.run_until_idle(1).await;
        let _ = p.run(CancellationToken::new()).await;
    });
}

#[allow(dead_code)]
fn expire_is_send(tx: &mut WriteTx, tenant: &TenantId, t: DateTime<Utc>) {
    let a = EntityActivity::new();
    send(a.expire(tx, tenant, t, None, 10));
}

#[test]
fn compiles() {}
