//! The `wallet-oidc` binary: `serve` runs the provider, `migrate` applies the database schema.
//!
//! All configuration is in the environment (see the README); the command line only chooses what to run. Logs are JSON on standard
//! error with a request id and a failure reason and nothing else; the level comes from `RUST_LOG` (default `info`).

use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// The command line.
#[derive(Parser)]
#[command(name = "wallet-oidc", version, about = "An OpenID Connect provider for wallet sign-in")]
struct Cli {
    /// What to run.
    #[command(subcommand)]
    command: Command,
}

/// The subcommands.
#[derive(Subcommand)]
enum Command {
    /// Serve the provider (the public listener and the metrics listener) until SIGTERM or Ctrl-C.
    Serve,
    /// Apply the database schema with the owner role in DATABASE_URL, then exit.
    Migrate,
}

/// Reads one environment variable (a non-Unicode value counts as unset).
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Starts the logs, builds the runtime and runs the command. Any error is printed (it never contains a secret) and the status is 1.
fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        // Logs go to standard error, so a command's own output stays clean on standard output.
        .with_writer(std::io::stderr)
        .json()
        .init();
    // The runtime is built by hand so that failing to build it is an ordinary error, not a panic.
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = match cli.command {
        Command::Serve => runtime.block_on(wallet_oidc::server::run_serve(env, wallet_oidc::server::shutdown_signal())),
        Command::Migrate => runtime.block_on(async {
            wallet_oidc::server::run_migrate(env).await?;
            println!("schema up to date");
            Ok(())
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Unit tests for this module.
#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// The command line is consistent.
    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }
}
