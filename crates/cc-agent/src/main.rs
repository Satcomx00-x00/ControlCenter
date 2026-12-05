mod conn;
mod desktop;
mod files;
mod kyber;
mod kyber_install;
mod kyber_setup;
#[cfg(windows)]
mod logfile;
mod service;
mod shell;
mod state;
mod sysmon;
mod tls;
mod update;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Control Center agent")]
struct Cli {
    /// State directory (server, pinned CA, agent secret).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Enroll this machine (if needed) and install the boot service. Run as admin/root.
    Install {
        /// Server URL, e.g. https://100.64.0.1:8443
        #[arg(long)]
        server: Option<String>,
        /// Enrollment token from `cc-server token-create`.
        #[arg(long, env = "CC_ENROLL_TOKEN")]
        token: Option<String>,
    },
    /// Remove the boot service.
    Uninstall,
    /// Enroll only (no service).
    Enroll {
        #[arg(long)]
        server: String,
        #[arg(long, env = "CC_ENROLL_TOKEN")]
        token: String,
    },
    /// Run in the foreground.
    Run,
    /// Print what the agent detects (desktop, Kyber, VPN address) and exit.
    Status,
    /// File session worker (started by the agent with a user's identity).
    #[cfg(unix)]
    #[command(hide = true)]
    FilesWorker,
    /// Windows service entry point (used by the service manager).
    #[command(hide = true)]
    Service,
}

fn init_logging() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let dir = cli.dir.unwrap_or_else(state::default_dir);
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    update::init();

    #[cfg(unix)]
    if matches!(cli.cmd, Cmd::FilesWorker) {
        return files::worker_main();
    }

    #[cfg(windows)]
    if matches!(cli.cmd, Cmd::Service) {
        // A service has no console: log to <dir>/logs/agent.log.
        update::AS_SERVICE.store(true, std::sync::atomic::Ordering::Relaxed);
        match logfile::LogFile::open(&dir) {
            Ok(file) => tracing_subscriber::fmt()
                .with_writer(file)
                .with_ansi(false)
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "info".into()),
                )
                .init(),
            Err(_) => init_logging(),
        }
        tracing::info!(
            version = update::VERSION,
            target = update::TARGET,
            "service starting"
        );
        return service::win::run(dir);
    }

    init_logging();
    let rt = tokio::runtime::Runtime::new()?;
    match cli.cmd {
        Cmd::Install { server, token } => {
            if state::State::load(&dir).is_err() {
                let (Some(server), Some(token)) = (server, token) else {
                    anyhow::bail!("this machine is not enrolled yet: pass --server and --token");
                };
                let st = rt.block_on(conn::enroll(&dir, &server, &token))?;
                println!("enrolled as {}", st.agent_id);
            }
            service::install(&dir)?;
        }
        Cmd::Uninstall => service::uninstall()?,
        Cmd::Enroll { server, token } => {
            let st = rt.block_on(conn::enroll(&dir, &server, &token))?;
            println!("enrolled as {} (state in {})", st.agent_id, dir.display());
        }
        Cmd::Run => rt.block_on(conn::run_forever(dir))?,
        Cmd::Status => {
            let st = state::State::load(&dir).ok();
            let (desktop, users) = desktop::detect();
            let kyber = kyber::detect(
                st.as_ref().and_then(|s| s.kyber_config.as_ref()),
                st.as_ref().and_then(|s| s.public_host.as_deref()),
            );
            println!("machine : {:?}", conn::machine_info());
            println!("desktop : {desktop:?}");
            println!("users   : {users:?}");
            println!("kyber   : {kyber:?}");
            println!("vpn ip  : {:?}", kyber::vpn_address());
        }
        Cmd::Service => anyhow::bail!("`service` is only for the Windows service manager"),
        #[cfg(unix)]
        Cmd::FilesWorker => unreachable!(),
    }
    Ok(())
}
