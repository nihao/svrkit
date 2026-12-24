#![forbid(unsafe_code)]
//! Minimal `svrkit` service demonstrating config-first TOML loading, `/health/live` &
//! `/health/ready` probes, a single application route, and graceful `ServerHost` shutdown.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;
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

fn build_router(
    cfg: &AppConfig,
    readiness: ReadinessRegistry,
    observation: ObservationConfig,
) -> axum::Router {
    let greeting = cfg.service.greeting.clone();
    let env_name = cfg.runtime.env.as_str();

    AppBuilder::new()
        .merge_stateless(health_router(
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
        .with_stack(HttpStack::default())
        .with_observation(observation)
        .build()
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

    ServerHost::new(bind)
        .with_drain_timeout(drain_timeout)
        .run_build(move |ctx| async move {
            let readiness = ReadinessRegistry::new(ctx.shutdown.clone());
            register_default_probes(&readiness)?;
            let _ = readiness.refresh_all().await;

            let mut supervisor = TaskSupervisor::<String>::new();
            readiness.spawn_refresh(&mut supervisor);

            let router = build_router(&cfg, readiness, ObservationConfig::new());
            Ok(HostBuild::new(router, supervisor))
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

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

        let server = tokio::spawn(async move {
            ServerHost::new(addr)
                .with_drain_timeout(Duration::from_secs(2))
                .serve_build_with_shutdown(
                    listener,
                    async move {
                        let _ = stop_rx.await;
                    },
                    move |ctx| async move {
                        let readiness = ReadinessRegistry::new(ctx.shutdown.clone());
                        register_default_probes(&readiness)?;
                        let _ = readiness.refresh_all().await;

                        let mut supervisor = TaskSupervisor::<String>::new();
                        readiness.spawn_refresh(&mut supervisor);

                        let router = build_router(&cfg, readiness, ObservationConfig::new());
                        Ok(HostBuild::new(router, supervisor))
                    },
                )
                .await
        });

        let _ = stop_tx.send(());
        server
            .await
            .expect("join server task")
            .expect("clean shutdown");
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn health_and_hello_routes_follow_readiness_lifecycle() {
        use axum::http::StatusCode;
        use serde_json::Value;

        let cfg: AppConfig = config_loader()
            .load_with_map(&HashMap::from([("GREETING", "hi-test")]))
            .expect("load config");
        let ctx = TestContext::new(1_760_000_000_000);
        let readiness = ReadinessRegistry::with_clock(
            ctx.host().shutdown.clone(),
            ctx.clock().clone(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(30),
        );
        register_default_probes(&readiness).expect("register probe");

        let readiness_for_build = readiness.clone();
        let host = ctx.build_router(|_ctx, obs| build_router(&cfg, readiness_for_build, obs));

        let live: Value = host
            .get("/health/live")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(live["code"], "SERVICE_LIVE");

        host.get("/health/ready")
            .send()
            .await
            .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

        let _ = readiness.refresh_all().await;
        let ready: Value = host
            .get("/health/ready")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(ready["code"], "SERVICE_READY");

        let hello: Value = host
            .get("/v1/hello")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(hello["message"], "hi-test");
        assert_eq!(hello["env"], "development");
    }
}
