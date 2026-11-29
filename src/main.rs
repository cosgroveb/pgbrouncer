mod config;
mod pool;
mod protocol;
mod relay;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use config::Config;
use pool::BackendPool;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("pgbrouncer: {message}");
            ExitCode::from(code)
        }
    }
}

async fn run() -> Result<(), (u8, String)> {
    let mut arguments = env::args_os().skip(1);
    let Some(argument) = arguments.next() else {
        return Err((64, "usage: pgbrouncer <config.toml>".to_owned()));
    };
    if arguments.next().is_some() {
        return Err((64, "accepts one TOML config file".to_owned()));
    }
    if argument == "--version" {
        println!("pgbrouncer {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let config =
        Arc::new(Config::load(&PathBuf::from(argument)).map_err(|error| (78, error.to_string()))?);
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| (71, format!("could not bind listener: {error}")))?;
    let pool = Arc::new(BackendPool::new(config.clone()));

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| (71, format!("could not accept client: {error}")))?;
        let config = config.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            relay::handle_client(stream, config, pool).await;
        });
    }
}
