//! Extensible multi-provider [`NotificationChannel`] trait and [`ChannelRouter`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use svrkit_core::BoxFuture;

use crate::pure::{
    ChannelKind, NotificationDeliveryResult, NotificationError, NotificationMessage,
};

/// Deprecated alias for [`svrkit_core::BoxFuture`].
#[deprecated(since = "0.4.0", note = "use `svrkit_core::BoxFuture` instead")]
pub type BoxNotifyFuture<'a, T> = BoxFuture<'a, T>;

/// Object-safe notification delivery provider contract.
pub trait NotificationChannel: Send + Sync {
    /// Logical channel kind implemented by this provider.
    fn kind(&self) -> ChannelKind;

    /// Stable provider name used for diagnostics and routing.
    fn provider_name(&self) -> &str;

    /// Delivers a validated [`NotificationMessage`].
    fn send<'a>(
        &'a self,
        message: &'a NotificationMessage,
    ) -> BoxFuture<'a, Result<NotificationDeliveryResult, NotificationError>>;
}

/// RPITIT extension trait for ergonomic async [`NotificationChannel`] implementations.
pub trait AsyncNotificationChannel: Send + Sync {
    fn kind(&self) -> ChannelKind;

    fn provider_name(&self) -> &str;

    fn send(
        &self,
        message: &NotificationMessage,
    ) -> impl Future<Output = Result<NotificationDeliveryResult, NotificationError>> + Send;
}

impl<T: AsyncNotificationChannel> NotificationChannel for T {
    fn kind(&self) -> ChannelKind {
        AsyncNotificationChannel::kind(self)
    }

    fn provider_name(&self) -> &str {
        AsyncNotificationChannel::provider_name(self)
    }

    fn send<'a>(
        &'a self,
        message: &'a NotificationMessage,
    ) -> BoxFuture<'a, Result<NotificationDeliveryResult, NotificationError>> {
        Box::pin(AsyncNotificationChannel::send(self, message))
    }
}

/// Multi-provider notification router keyed by named channel route (for example `"ops-slack"`,
/// `"billing-email"`, `"tenant-webhook"`).
#[derive(Default, Clone)]
pub struct ChannelRouter {
    routes: BTreeMap<String, Arc<dyn NotificationChannel>>,
}

impl ChannelRouter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provider under a named route (overwriting any previous binding for `route`).
    #[must_use]
    pub fn register(
        mut self,
        route: impl Into<String>,
        channel: Arc<dyn NotificationChannel>,
    ) -> Self {
        self.routes.insert(route.into(), channel);
        self
    }

    /// Resolves a registered channel by route name.
    #[must_use]
    pub fn get(&self, route: &str) -> Option<&Arc<dyn NotificationChannel>> {
        self.routes.get(route)
    }

    /// Returns all registered route names in deterministic sorted order.
    #[must_use]
    pub fn route_names(&self) -> Vec<&str> {
        self.routes.keys().map(String::as_str).collect()
    }

    /// Dispatches `message` through the provider registered at `route`.
    pub async fn send(
        &self,
        route: &str,
        message: &NotificationMessage,
    ) -> Result<NotificationDeliveryResult, NotificationError> {
        let Some(channel) = self.routes.get(route) else {
            return Err(NotificationError::ChannelNotFound(route.to_owned()));
        };
        channel.send(message).await
    }
}
