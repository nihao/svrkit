#![forbid(unsafe_code)]
//! Minimal `svrkit` service demonstrating config-first TOML loading, `/health/live` &
//! `/health/ready` probes via `StartupContext::readiness`, automatic `Server` probe refresh &
//! supervision, and graceful shutdown.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;
use svrkit::config::TomlConfigLoader;
use svrkit::prelude::*;

const EMBEDDED_CONFIG: &str = r#"
[runtime]
env = "${APP_ENV:-development}"

[http]
bind_addr = "${BIND_ADDR:-127.0.0.1:8080}"
drain_timeout_secs = 5

[service]
name = "${SERVICE_NAME:-minimal-service}"
greeting = "${GREETING:-hello from svrkit}"
"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppConfig {
    runtime: RuntimeConfig,
    http: HttpConfig,
    service: ServiceConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeConfig {
    env: RuntimeEnv,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpConfig {
    bind_addr: String,
    drain_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceConfig {
    name: String,
    greeting: String,
}

fn config_loader() -> TomlConfigLoader<'static> {
    TomlConfigLoader::new("config/minimal.toml", EMBEDDED_CONFIG)
        .with_default_path("config/minimal.toml")
        .with_env_override_var("MINIMAL_CONFIG")
}

fn configure_router(
    app: RouterBuilder<()>,
    cfg: &AppConfig,
    readiness: ReadinessRegistry,
) -> RouterBuilder<()> {
    let greeting = cfg.service.greeting.clone();
    let env_name = cfg.runtime.env.as_str();

    app.merge_stateless(health_router(
        cfg.service.name.clone(),
        env!("CARGO_PKG_VERSION"),
        readiness,
    ))
    .route(
        "/v1/hello",
        get(move || {
            let greeting = greeting.clone();
            async move {
                Json(json!({
                    "message": greeting,
                    "env": env_name,
                }))
            }
        }),
    )
}

fn build_router(cfg: &AppConfig, readiness: ReadinessRegistry) -> axum::Router {
    // `RouterBuilder::new()` automatically applies default `HttpDefaults`
    // (1 MiB body limit, 15s header timeout, baseline security headers, tracing, 404/405 Problems).
    configure_router(RouterBuilder::new(), cfg, readiness).build()
}

fn register_default_probes(readiness: &ReadinessRegistry) -> Result<(), String> {
    readiness
        .register_critical("self", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .map_err(|err| err.to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg: AppConfig = config_loader().load_from_env()?;
    let bind: SocketAddr = cfg.http.bind_addr.parse()?;
    let drain_timeout = Duration::from_secs(cfg.http.drain_timeout_secs);

    // `Server::run` provides a single `ctx.readiness`, automatically performs the initial
    // probe refresh, schedules periodic refreshes, and drains gracefully on shutdown.
    Server::new(bind)
        .with_drain_timeout(drain_timeout)
        .run(move |ctx| async move {
            register_default_probes(&ctx.readiness)?;
            let router = build_router(&cfg, ctx.readiness);
            Ok::<_, String>(ServerParts::from_router(router))
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use svrkit::runtime::ReadinessCode;

    use super::*;

    #[test]
    fn toml_loader_interpolates_defaults_and_overrides() {
        let cfg: AppConfig = config_loader()
            .load_with_map(&HashMap::from([
                ("APP_ENV", "production"),
                ("GREETING", "welcome"),
            ]))
            .expect("load config");

        assert!(cfg.runtime.env.is_production());
        assert_eq!(cfg.http.bind_addr, "127.0.0.1:8080");
        assert_eq!(cfg.service.greeting, "welcome");
    }

    #[tokio::test]
    async fn server_host_serves_and_drains_gracefully_on_loopback() {
        let cfg: AppConfig = config_loader()
            .load_with_map(&HashMap::<&str, &str>::new())
            .expect("load config");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (reg_tx, reg_rx) = tokio::sync::oneshot::channel::<ReadinessRegistry>();

        let server = tokio::spawn(async move {
            Server::new(addr)
                .with_drain_timeout(Duration::from_secs(2))
                .serve_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        register_default_probes(&ctx.readiness)?;
                        let _ = reg_tx.send(ctx.readiness.clone());
                        let router = build_router(&cfg, ctx.readiness);
                        Ok::<_, String>(ServerParts::from_router(router))
                    },
                )
                .await
        });

        let readiness = reg_rx.await.expect("receive startup readiness");
        tokio::time::timeout(Duration::from_secs(1), async {
            while !readiness.is_ready() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server auto-refreshes registered probes on startup");

        let _ = stop_tx.send(());
        server
            .await
            .expect("join server task")
            .expect("clean shutdown");

        assert!(!readiness.is_ready());
        assert_eq!(readiness.snapshot().code, ReadinessCode::ShuttingDown);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn health_and_hello_routes_follow_readiness_lifecycle() {
        use axum::http::StatusCode;
        use serde_json::Value;
        use svrkit::runtime::DEFAULT_READINESS_MAX_AGE;
        use svrkit::testing::TestContext;

        let cfg: AppConfig = config_loader()
            .load_with_map(&HashMap::from([("GREETING", "hi-test")]))
            .expect("load config");
        let ctx = TestContext::new(1_760_000_000_000);
        register_default_probes(ctx.readiness()).expect("register probe");

        let client = ctx
            .build_stateless_app(|ctx, app| configure_router(app, &cfg, ctx.readiness().clone()));

        let live: Value = client
            .get("/health/live")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(live["code"], "SERVICE_LIVE");

        // In tests, probe refresh is controlled explicitly via `ctx.readiness().refresh_all()`.
        client
            .get("/health/ready")
            .send()
            .await
            .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

        let _ = ctx.readiness().refresh_all().await;
        let ready: Value = client
            .get("/health/ready")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(ready["code"], "SERVICE_READY");

        let hello: Value = client
            .get("/v1/hello")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(hello["message"], "hi-test");
        assert_eq!(hello["env"], "development");

        // Unified clock: advancing past readiness max_age turns readiness stale.
        ctx.advance_clock(DEFAULT_READINESS_MAX_AGE + Duration::from_secs(1));
        client
            .get("/health/ready")
            .send()
            .await
            .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

        let _ = ctx.readiness().refresh_all().await;
        client
            .get("/health/ready")
            .send()
            .await
            .assert_status(StatusCode::OK);

        // Unified shutdown: beginning shutdown immediately marks readiness unready.
        ctx.begin_shutdown();
        assert!(ctx.shutdown().is_shutting_down());
        client
            .get("/health/ready")
            .send()
            .await
            .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");
    }
}
