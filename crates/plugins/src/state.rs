//! Namespaced plugin state (spec 7: "Namespaced state and tenant isolation.

use async_trait::async_trait;

use crate::PluginError;

/// A private key-value namespace for one plugin instance and one tenant.
#[async_trait]
pub trait ScopedState: Send {
    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError>;

    async fn put(&mut self, key: &str, value: &[u8]) -> Result<(), PluginError>;

    /// Returns whether the key existed.
    async fn delete(&mut self, key: &str) -> Result<bool, PluginError>;

    /// Up to `limit` entries whose key starts with `prefix`, strictly after `after` when given.
    async fn scan(
        &mut self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, PluginError>;
}
