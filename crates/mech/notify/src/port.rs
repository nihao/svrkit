//! Extensible multi-provider [`NotificationChannel`] (RPITIT), object-safe
//! [`DynNotificationChannel`], and [`ChannelRouter`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use svrkit_core::BoxFuture;

use crate::message::{
    ChannelKind, NotificationDeliveryResult, NotificationError, NotificationMessage,
};

/// Primary zero-allocation RPITIT notification delivery provider contract.
pub trait NotificationChannel: Send + Sync {
    /// Logical channel kind implemented by this provider.
    fn kind(&self) -> ChannelKind;

    /// Stable provider name used for diagnostics and routing.
    fn provider_name(&self) -> &str;

    /// Delivers a validated [`NotificationMessage`].
    fn send(
        &self,
        message: &NotificationMessage,
    ) -> impl Future<Output = Result<NotificationDeliveryResult, NotificationError>> + Send;
}

/// Object-safe dynamic-dispatch wrapper for [`NotificationChannel`]
/// (`Arc<dyn DynNotificationChannel>`).
pub trait DynNotificationChannel: Send + Sync {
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

impl<T: NotificationChannel> DynNotificationChannel for T {
    fn kind(&self) -> ChannelKind {
        NotificationChannel::kind(self)
    }

    fn provider_name(&self) -> &str {
        NotificationChannel::provider_name(self)
    }

    fn send<'a>(
        &'a self,
        message: &'a NotificationMessage,
    ) -> BoxFuture<'a, Result<NotificationDeliveryResult, NotificationError>> {
        Box::pin(NotificationChannel::send(self, message))
    }
}

/// Multi-provider notification router keyed by named channel route (for example `"ops-slack"`,
/// `"billing-email"`, `"tenant-webhook"`).
#[derive(Default, Clone)]
pub struct ChannelRouter {
    routes: BTreeMap<String, Arc<dyn DynNotificationChannel>>,
}

impl ChannelRouter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a dynamically-erased provider under a named route (overwriting any previous
    /// binding for `route`).
    #[must_use]
    pub fn register(
        mut self,
        route: impl Into<String>,
        channel: Arc<dyn DynNotificationChannel>,
    ) -> Self {
        self.routes.insert(route.into(), channel);
        self
    }

    /// Resolves a registered channel by route name.
    #[must_use]
    pub fn get(&self, route: &str) -> Option<&Arc<dyn DynNotificationChannel>> {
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
