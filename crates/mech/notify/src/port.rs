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

impl core::fmt::Debug for ChannelRouter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let routes: Vec<(&str, &str)> = self
            .routes
            .iter()
            .map(|(k, v)| (k.as_str(), v.provider_name()))
            .collect();
        f.debug_struct("ChannelRouter")
            .field("routes", &routes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::EpochMs;

    use super::*;

    struct MemoryChannel;

    impl NotificationChannel for MemoryChannel {
        fn kind(&self) -> ChannelKind {
            ChannelKind::InApp
        }

        fn provider_name(&self) -> &str {
            "in-memory"
        }

        async fn send(
            &self,
            message: &NotificationMessage,
        ) -> Result<NotificationDeliveryResult, NotificationError> {
            Ok(NotificationDeliveryResult::sent(Some(format!(
                "mem:{}",
                message.id()
            ))))
        }
    }

    #[tokio::test]
    async fn channel_router_dispatches_and_reports_missing_routes()
    -> Result<(), Box<dyn std::error::Error>> {
        let router = ChannelRouter::new().register("in-app", Arc::new(MemoryChannel));
        assert_eq!(router.route_names(), vec!["in-app"]);

        let msg = NotificationMessage::new(
            "n-1",
            "user-1",
            "Subject",
            "Body",
            EpochMs::from_millis(1_700_000_000_000),
        )?;
        let res = router.send("in-app", &msg).await?;
        assert_eq!(res.provider_message_id(), Some("mem:n-1"));

        let missing = router.send("unknown", &msg).await;
        assert_eq!(
            missing,
            Err(NotificationError::ChannelNotFound("unknown".to_owned()))
        );
        Ok(())
    }
}
