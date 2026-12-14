//! Where each sink puts the origin marker (spec 8.2 alert-loop prevention), for ingestion to
//! recognise SFD's own findings when an external platform feeds them back.

/// OTLP log-record attributes (every record, redacted or not).
pub mod otlp {
    pub const DEPLOYMENT_ID: &str = "sfd.origin.deployment_id";
    pub const FINDING_ID: &str = "sfd.origin.finding_id";
    pub const REVISION: &str = "sfd.origin.revision";
    /// Also on every record: the stable event id, for deduplication.
    pub const EVENT_ID: &str = "sfd.event.id";
    /// Resource attribute repeating the deployment id.
    pub const RESOURCE_DEPLOYMENT_ID: &str = "sfd.deployment.id";
}

/// Webhook body (CloudEvents structured JSON), as JSON pointers (RFC 6901).
pub mod webhook {
    pub const DEPLOYMENT_ID: &str = "/data/origin/deployment_id";
    pub const FINDING_ID: &str = "/data/origin/finding_id";
    /// JSON integer.
    pub const REVISION: &str = "/data/origin/revision";
    /// The event id: the CloudEvents `id`, also `/data/event_id` and the `webhook-id` header.
    pub const EVENT_ID: &str = "/id";
    /// CloudEvents `source`: `/sfd/deployments/<percent-encoded deployment id>/tenants/<tenant>`.
    pub const SOURCE: &str = "/source";
    pub const SOURCE_PREFIX: &str = "/sfd/deployments/";
    /// `content-type` of every webhook delivery.
    pub const CONTENT_TYPE: &str = crate::payload::CONTENT_TYPE;
}

/// Slack message metadata (`metadata.event_type` / `metadata.event_payload.<key>`).
pub mod slack {
    pub const METADATA_EVENT_TYPE: &str = "sfd_finding";
    pub const DEPLOYMENT_ID: &str = "deployment_id";
    pub const FINDING_ID: &str = "finding_id";
    /// JSON integer.
    pub const REVISION: &str = "revision";
    pub const EVENT_ID: &str = "event_id";
}

#[cfg(test)]
mod tests {
    #[test]
    fn otlp_constants_are_the_ones_the_sink_uses() {
        assert_eq!(
            super::otlp::DEPLOYMENT_ID,
            crate::otlp::ATTR_ORIGIN_DEPLOYMENT_ID
        );
        assert_eq!(super::otlp::FINDING_ID, crate::otlp::ATTR_ORIGIN_FINDING_ID);
        assert_eq!(super::otlp::REVISION, crate::otlp::ATTR_ORIGIN_REVISION);
        assert_eq!(super::otlp::EVENT_ID, crate::otlp::ATTR_EVENT_ID);
        assert_eq!(
            super::otlp::RESOURCE_DEPLOYMENT_ID,
            crate::otlp::RES_DEPLOYMENT_ID
        );
        assert_eq!(
            super::slack::METADATA_EVENT_TYPE,
            crate::slack::METADATA_EVENT_TYPE
        );
    }
}
