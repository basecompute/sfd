//! How [`crate::JetStreamStream`] connects to NATS.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use async_nats::{ConnectOptions, ServerAddr};

use crate::error::StreamError;
use crate::ledger::Ledger;
use crate::names::StreamAddress;

/// How to authenticate.
#[derive(Clone)]
pub enum Credentials {
    File(PathBuf),
    NKeySeed(String),
    Token(String),
    UserPassword { user: String, password: String },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(p) => f.debug_tuple("File").field(p).finish(),
            Self::NKeySeed(_) => f.write_str("NKeySeed(<redacted>)"),
            Self::Token(_) => f.write_str("Token(<redacted>)"),
            Self::UserPassword { user, .. } => f
                .debug_struct("UserPassword")
                .field("user", user)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsSettings {
    pub root_certificates: Vec<PathBuf>,
    pub client_certificate: Option<(PathBuf, PathBuf)>,
    pub server_name: Option<String>,
    pub handshake_first: bool,
}

#[derive(Debug, Clone)]
pub struct ConnectionSettings {
    pub servers: Vec<String>,
    pub credentials: Option<Credentials>,
    pub tls: Option<TlsSettings>,
    pub allow_plaintext_remote: bool,
    pub name: Option<String>,
    pub connection_timeout: Duration,
    pub inbox_prefix: Option<String>,
}

impl ConnectionSettings {
    pub fn new<S: Into<String>>(servers: impl IntoIterator<Item = S>) -> Self {
        Self {
            servers: servers.into_iter().map(Into::into).collect(),
            credentials: None,
            tls: None,
            allow_plaintext_remote: false,
            name: None,
            connection_timeout: Duration::from_secs(5),
            inbox_prefix: None,
        }
    }

    fn is_loopback(host: &str) -> bool {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Parses the servers and checks the TLS policy.
    pub fn server_addrs(&self) -> Result<Vec<ServerAddr>, StreamError> {
        if self.servers.is_empty() {
            return Err(StreamError::InvalidConfig("no NATS servers given".into()));
        }
        let mut addrs = Vec::with_capacity(self.servers.len());
        for s in &self.servers {
            let addr: ServerAddr = s
                .parse()
                .map_err(|e| StreamError::InvalidConfig(format!("NATS server {s:?}: {e}")))?;
            if addr.has_user_pass() {
                return Err(StreamError::InvalidConfig(format!(
                    "NATS server {s:?} embeds credentials in the URL; use `credentials`"
                )));
            }
            let remote = !Self::is_loopback(addr.host());
            if remote && !self.allow_plaintext_remote && self.tls.is_none() && !addr.tls_required()
            {
                return Err(StreamError::InvalidConfig(format!(
                    "NATS server {s:?} is not on loopback: TLS is required (set `tls`, or \
                     `allow_plaintext_remote` to accept plaintext)"
                )));
            }
            addrs.push(addr);
        }
        Ok(addrs)
    }

    /// Connect options implementing these settings.
    pub async fn connect_options(&self) -> Result<ConnectOptions, StreamError> {
        let addrs = self.server_addrs()?;
        let any_remote = addrs.iter().any(|a| !Self::is_loopback(a.host()));
        let mut options = ConnectOptions::new()
            .ignore_discovered_servers()
            .retain_servers_order()
            .connection_timeout(self.connection_timeout);
        if let Some(name) = &self.name {
            options = options.name(name);
        }
        if let Some(prefix) = &self.inbox_prefix {
            options = options.custom_inbox_prefix(prefix);
        }
        options = match &self.credentials {
            None => options,
            Some(Credentials::File(path)) => options.credentials_file(path).await.map_err(|e| {
                StreamError::InvalidConfig(format!("NATS credentials file {}: {e}", path.display()))
            })?,
            Some(Credentials::NKeySeed(seed)) => options.nkey(seed.clone()),
            Some(Credentials::Token(token)) => options.token(token.clone()),
            Some(Credentials::UserPassword { user, password }) => {
                options.user_and_password(user.clone(), password.clone())
            }
        };
        if let Some(tls) = &self.tls {
            options = options.require_tls(true);
            for root in &tls.root_certificates {
                options = options.add_root_certificates(root.clone());
            }
            if let Some((cert, key)) = &tls.client_certificate {
                options = options.add_client_certificate(cert.clone(), key.clone());
            }
            if let Some(name) = &tls.server_name {
                options = options.tls_server_name(name);
            }
            if tls.handshake_first {
                options = options.tls_first();
            }
        } else if any_remote && !self.allow_plaintext_remote {
            options = options.require_tls(true);
        }
        Ok(options)
    }

    pub async fn connect(&self) -> Result<async_nats::Client, StreamError> {
        let addrs = self.server_addrs()?;
        self.connect_options()
            .await?
            .connect(addrs)
            .await
            .map_err(|e| StreamError::Transport(format!("connect to NATS: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsPermissions {
    pub publish: Vec<String>,
    pub subscribe: Vec<String>,
}

impl NatsPermissions {
    /// `inbox_prefix` must match [`ConnectionSettings::inbox_prefix`] (`_INBOX` by default).
    pub fn for_streams(addresses: &[StreamAddress], inbox_prefix: &str) -> Self {
        let mut publish = vec!["$JS.API.INFO".to_owned()];
        for a in addresses {
            let stream = a.stream_name();
            let bucket = Ledger::bucket_name(a);
            let kv_stream = format!("KV_{bucket}");
            publish.push(a.subject_filter());
            for name in [&stream, &kv_stream] {
                for api in ["INFO", "CREATE", "UPDATE", "DELETE", "MSG.GET"] {
                    publish.push(format!("$JS.API.STREAM.{api}.{name}"));
                }
                for api in [
                    "CREATE",
                    "DURABLE.CREATE",
                    "INFO",
                    "DELETE",
                    "MSG.NEXT",
                    "RESET",
                ] {
                    publish.push(format!("$JS.API.CONSUMER.{api}.{name}"));
                    publish.push(format!("$JS.API.CONSUMER.{api}.{name}.>"));
                }
                publish.push(format!("$JS.API.CONSUMER.NAMES.{name}"));
                publish.push(format!("$JS.API.DIRECT.GET.{name}.>"));
                publish.push(format!("$JS.API.DIRECT.GET.{name}"));
                publish.push(format!("$JS.ACK.{name}.>"));
                publish.push(format!("$JS.FC.{name}.>"));
            }
            publish.push(format!("$KV.{bucket}.>"));
        }
        Self {
            publish,
            subscribe: vec![format!("{inbox_prefix}.>")],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_required_off_loopback() {
        for ok in [
            "nats://127.0.0.1:4222",
            "nats://localhost:4222",
            "nats://[::1]:4222",
        ] {
            assert!(ConnectionSettings::new([ok]).server_addrs().is_ok(), "{ok}");
        }
        let remote = ConnectionSettings::new(["nats://10.0.0.5:4222"]);
        assert!(matches!(
            remote.server_addrs(),
            Err(StreamError::InvalidConfig(m)) if m.contains("TLS is required")
        ));
        assert!(
            ConnectionSettings::new(["tls://10.0.0.5:4222"])
                .server_addrs()
                .is_ok()
        );
        let mut with_tls = ConnectionSettings::new(["nats://broker.example:4222"]);
        with_tls.tls = Some(TlsSettings::default());
        assert!(with_tls.server_addrs().is_ok());
        let mut plain = remote.clone();
        plain.allow_plaintext_remote = true;
        assert!(plain.server_addrs().is_ok());
        assert!(
            ConnectionSettings::new(Vec::<String>::new())
                .server_addrs()
                .is_err()
        );
        assert!(
            ConnectionSettings::new(["nats://u:p@127.0.0.1:4222"])
                .server_addrs()
                .is_err()
        );
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let c = Credentials::UserPassword {
            user: "sfd".into(),
            password: "hunter2".into(),
        };
        assert!(!format!("{c:?}").contains("hunter2"));
        assert!(!format!("{:?}", Credentials::Token("tok-secret".into())).contains("tok-secret"));
    }
}
