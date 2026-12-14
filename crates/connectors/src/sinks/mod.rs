//! Native vendor outputs beside the webhook, Slack and OTLP sinks.

pub(crate) mod common;
pub mod elasticsearch;
pub mod email;
pub mod jira;
pub mod opsgenie;
pub mod pagerduty;
pub mod servicenow;
pub(crate) mod socket;
pub mod splunk;
pub mod syslog;
pub mod teams;

pub use common::{Lifecycle, finding_key, lifecycle};
