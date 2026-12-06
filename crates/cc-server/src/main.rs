mod agent_pkg;
mod agent_ws;
mod api;
mod auth;
mod config;
mod db;
mod desktop;
mod hub;
mod kyber_pkg;
mod oidc;
mod pki;
mod ui;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::Context;
use axum::{
    Router,
    routing::{get, post, put},
};
use clap::{Parser, Subcommand};
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

use crate::{auth::SessionKeys, config::Config, db::Db, hub::Hub, pki::Pki};

#[derive(Parser)]
#[command(version, about = "Control Center server")]
struct Cli {
    /// Path to the config file.
    #[arg(long, short, env = "CC_SERVER_CONFIG", default_value = default_config_path())]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

fn default_config_path() -> &'static str {
    if cfg!(unix) {
        "/etc/cc-server/config.toml"
    } else {
        "cc-server.toml"
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a default config (if missing), create the CA and the database.
    Init {
        /// Names/IPs for the server certificate, e.g. the VPN IP.
        #[arg(long = "name")]
        names: Vec<String>,
    },
    /// Create or update an operator account (password read from the terminal
    /// or from CC_PASSWORD).
    UserAdd { username: String },
    /// Create an enrollment token for new agents.
    TokenCreate {
        /// Validity in hours.
        #[arg(long, default_value_t = 24)]
        hours: u32,
        /// How many machines may enroll with it.
        #[arg(long, default_value_t = 1)]
        uses: u32,
    },
    /// Download the Kyber Windows installer from GitLab (or take --file), show
    /// its SHA-256 and, once approved, pin it for agent installs.
    KyberFetch {
        /// Release tag, e.g. 0.29.0. Default: the latest release.
        #[arg(long)]
        version: Option<String>,
        /// Use this local installer instead of downloading (needs --version).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Approve without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Download a Control Center release's agent update files (GitHub, or
    /// --from DIR), check their signatures and pin that version: connected
    /// agents running another version update themselves.
    AgentFetch {
        /// Version without the leading "v", e.g. 0.2.0.
        version: String,
        /// Read update-<target>.bin(.minisig) from this directory instead of GitHub.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Pin without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Stop offering agent updates.
    AgentUnpin,
    /// Run the server.
    Serve,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Db,
    pub hub: Hub,
    pub keys: Arc<SessionKeys>,
    pub pki: Arc<Pki>,
    pub oidc: Arc<oidc::OidcKeys>,
    pub downloads: kyber_pkg::Downloads,
    pub update_attempts: agent_pkg::Attempts,
}

fn open(config: &Config) -> anyhow::Result<(Db, Pki)> {
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("creating {}", config.data_dir.display()))?;
    let pki = Pki::load_or_create(
        &config.data_dir.join("pki"),
        &config.cert_names(),
        &config.ca_permitted(),
    )?;
    let db = Db::open(&config.data_dir.join("cc-server.db"))?;
    Ok((db, pki))
}

fn load_config(path: &std::path::Path) -> anyhow::Result<Config> {
    if path.exists() {
        Config::load(path)
    } else {
        anyhow::bail!("{} not found: run `cc-server init` first", path.display())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { names } => {
            let config = if cli.config.exists() {
                Config::load(&cli.config)?
            } else {
                let config = Config {
                    public_names: names,
                    ..Config::default()
                };
                if let Some(dir) = cli.config.parent().filter(|d| !d.as_os_str().is_empty()) {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&cli.config, toml::to_string_pretty(&config)?)?;
                println!("wrote {}", cli.config.display());
                config
            };
            let (_, pki) = open(&config)?;
            println!("CA fingerprint (sha256): {}", pki.ca_fingerprint);
            println!("next: `cc-server user-add <name>`, then `cc-server token-create`");
        }
        Cmd::UserAdd { username } => {
            let config = load_config(&cli.config)?;
            let (db, _) = open(&config)?;
            let password = match std::env::var("CC_PASSWORD") {
                Ok(p) => p,
                Err(_) => {
                    let p = rpassword::prompt_password("password: ")?;
                    anyhow::ensure!(
                        p == rpassword::prompt_password("again: ")?,
                        "passwords differ"
                    );
                    p
                }
            };
            anyhow::ensure!(password.len() >= 8, "use at least 8 characters");
            db.upsert_operator(&username, &auth::hash_password(&password)?)?;
            db.audit("cli", "operator.upsert", Some(&username), None);
            println!("operator {username} saved");
        }
        Cmd::TokenCreate { hours, uses } => {
            let config = load_config(&cli.config)?;
            let (db, pki) = open(&config)?;
            let secret = auth::random_secret();
            db.add_enroll_token(
                &auth::sha256_hex(&secret),
                db::now() + i64::from(hours) * 3600,
                uses,
            )?;
            db.audit(
                "cli",
                "token.create",
                None,
                Some(&format!("hours={hours} uses={uses}")),
            );
            println!(
                "{}",
                auth::EnrollToken::format(&secret, &pki.ca_fingerprint)
            );
        }
        Cmd::KyberFetch { version, file, yes } => {
            let config = load_config(&cli.config)?;
            let data_dir = config.data_dir.clone();
            let (inst, staging) = tokio::task::spawn_blocking(move || {
                kyber_pkg::fetch(&data_dir, version.as_deref(), file.as_deref())
            })
            .await??;
            println!(
                "Kyber installer {}
  size   {} bytes
  sha256 {}",
                inst.version, inst.size, inst.sha256
            );
            let ok = yes || {
                print!("pin this installer for agent installs? [y/N] ");
                use std::io::Write;
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim().eq_ignore_ascii_case("y")
            };
            if ok {
                kyber_pkg::approve(&config.data_dir, &inst, &staging)?;
                let (db, _) = open(&config)?;
                db.audit(
                    "cli",
                    "kyber.pin",
                    None,
                    Some(&format!("{} sha256={}", inst.version, inst.sha256)),
                );
                println!("pinned");
            } else {
                std::fs::remove_file(&staging).ok();
                println!("discarded");
            }
        }
        Cmd::AgentFetch { version, from, yes } => {
            let config = load_config(&cli.config)?;
            let data_dir = config.data_dir.clone();
            let v = version.trim_start_matches('v').to_string();
            let pinned = tokio::task::spawn_blocking(move || {
                agent_pkg::fetch(&data_dir, &v, from.as_deref(), None)
            })
            .await??;
            let mut targets: Vec<_> = pinned.targets.keys().cloned().collect();
            targets.sort();
            println!(
                "agent {}: {} targets ({})",
                pinned.version,
                targets.len(),
                targets.join(", ")
            );
            let ok = yes || {
                print!("pin this version? connected agents will update [y/N] ");
                use std::io::Write;
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim().eq_ignore_ascii_case("y")
            };
            if ok {
                agent_pkg::pin(&config.data_dir, &pinned)?;
                let (db, _) = open(&config)?;
                db.audit("cli", "agent.pin", None, Some(&pinned.version));
                println!("pinned; connected agents update within a minute");
            } else {
                println!("not pinned");
            }
        }
        Cmd::AgentUnpin => {
            let config = load_config(&cli.config)?;
            agent_pkg::unpin(&config.data_dir)?;
            let (db, _) = open(&config)?;
            db.audit("cli", "agent.unpin", None, None);
            println!("agent updates disabled");
        }
        Cmd::Serve => serve(load_config(&cli.config)?).await?,
    }
    Ok(())
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let (db, pki) = open(&config)?;
    let keys = SessionKeys::load_or_create(&config.data_dir)?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        &pki.server_cert_path,
        &pki.server_key_path,
    )
    .await
    .context("loading server certificate")?;

    let state = AppState {
        config: Arc::new(config.clone()),
        db,
        hub: Hub::default(),
        keys: Arc::new(keys),
        pki: Arc::new(pki),
        oidc: Arc::new(oidc::OidcKeys::load_or_create(&config.data_dir)?),
        downloads: kyber_pkg::Downloads::default(),
        update_attempts: agent_pkg::Attempts::default(),
    };
    tracing::info!(issuer = %config.external_url(), "OIDC issuer for Kyber controllers");

    let api = Router::new()
        .route("/login", post(api::login))
        .route("/machines", get(api::machines))
        .route("/machines/{id}", get(api::machine))
        .route("/logout", post(desktop::logout))
        .route("/machines/{id}/shell", get(api::shell_ws))
        .route("/machines/{id}/connect", post(desktop::connect))
        .route("/machines/{id}/files", get(api::files_ws))
        .route("/machines/{id}/metrics", get(api::metrics_ws))
        .route("/machines/{id}/inventory", get(api::inventory))
        .route("/machines/{id}/tags", put(api::set_tags))
        .route("/tags", get(api::tags))
        .route("/audit", get(api::audit))
        .route("/tags/{tag}", post(api::tag_machines))
        .route("/machines/{id}/kyber/install", post(desktop::install_kyber))
        // Bearer tokens only (no cookies), so any origin may call the API:
        // the Tauri and mobile apps run on their own origins.
        .layer(CorsLayer::permissive());

    let mut app = Router::new()
        .route("/agent/ws", get(agent_ws::handler))
        .route("/agent/download/{token}", get(kyber_pkg::download))
        .route("/ca.pem", get(api::ca_pem))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/oidc/jwks", get(oidc::jwks))
        // Called cross-origin by the Kyber web client (no cookies).
        .route(
            "/kyhub/machines/{action}",
            post(desktop::refresh_connection).layer(CorsLayer::permissive()),
        )
        .nest("/api", api);
    // The embedded UI, or a folder given in the config (UI development).
    app = match &config.ui_dir {
        Some(ui) => {
            app.fallback_service(ServeDir::new(ui).fallback(ServeFile::new(ui.join("index.html"))))
        }
        None => app.fallback(ui::serve),
    };
    let app = app.layer(TraceLayer::new_for_http()).with_state(state);

    tracing::info!(listen = %config.listen, "cc-server listening (https)");
    axum_server::bind_rustls(config.listen, tls)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}
