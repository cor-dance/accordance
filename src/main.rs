// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! CLI daemon entry point for the `accordance` XMPP stanza router.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use accordance::{
    AclPolicy, DEFAULT_MAX_FRAME_SIZE, DEFAULT_OUTBOUND_QUEUE_CAPACITY, ExiCodecConfig,
    ProtocolNamespaces, RouterServer, ServerConfig, TlsMaterial, TlsPaths, WireEncoding,
};
use serde::Deserialize;
use tokio::sync::oneshot;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FileConfig {
    domain: Option<String>,
    listen: Option<String>,
    listen_unix: Option<PathBuf>,
    unix_mode: Option<String>,
    upstream: Option<String>,
    upstream_sni: Option<String>,
    max_frame_size: Option<usize>,
    outbound_queue_capacity: Option<usize>,
    keepalive_secs: Option<u64>,
    encoding: Option<WireEncoding>,
    grammar: Option<PathBuf>,
    namespaces: Option<ProtocolNamespaces>,
    tls: Option<TlsPaths>,
    acl: Option<AclPolicy>,
}

#[derive(Debug, Default)]
struct CliArgs {
    config: Option<PathBuf>,
    domain: Option<String>,
    listen: Option<String>,
    listen_unix: Option<PathBuf>,
    unix_mode: Option<String>,
    upstream: Option<String>,
    upstream_sni: Option<String>,
    max_frame_size: Option<usize>,
    outbound_queue_capacity: Option<usize>,
    keepalive_secs: Option<u64>,
    encoding: Option<WireEncoding>,
    framing_ns: Option<String>,
    interest_ns: Option<String>,
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    grammar: Option<PathBuf>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut cli = CliArgs::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut need = |flag: &str| {
            args.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("accordance {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--config" => cli.config = Some(PathBuf::from(need("--config")?)),
            "--domain" => cli.domain = Some(need("--domain")?),
            "--listen" => cli.listen = Some(need("--listen")?),
            "--listen-unix" => cli.listen_unix = Some(PathBuf::from(need("--listen-unix")?)),
            "--unix-mode" => cli.unix_mode = Some(need("--unix-mode")?),
            "--upstream" => cli.upstream = Some(need("--upstream")?),
            "--upstream-sni" => cli.upstream_sni = Some(need("--upstream-sni")?),
            "--max-frame-size" => {
                let raw = need("--max-frame-size")?;
                cli.max_frame_size = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --max-frame-size {raw:?}: {e}"))?,
                );
            }
            "--outbound-queue-capacity" => {
                let raw = need("--outbound-queue-capacity")?;
                cli.outbound_queue_capacity = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --outbound-queue-capacity {raw:?}: {e}"))?,
                );
            }
            "--keepalive-secs" => {
                let raw = need("--keepalive-secs")?;
                cli.keepalive_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --keepalive-secs {raw:?}: {e}"))?,
                );
            }
            "--encoding" => {
                let raw = need("--encoding")?;
                cli.encoding = Some(WireEncoding::from_str(&raw)?);
            }
            "--framing-ns" => cli.framing_ns = Some(need("--framing-ns")?),
            "--interest-ns" => cli.interest_ns = Some(need("--interest-ns")?),
            "--ca" => cli.ca = Some(PathBuf::from(need("--ca")?)),
            "--cert" => cli.cert = Some(PathBuf::from(need("--cert")?)),
            "--key" => cli.key = Some(PathBuf::from(need("--key")?)),
            "--grammar" => cli.grammar = Some(PathBuf::from(need("--grammar")?)),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cli)
}

fn print_help() {
    println!(
        "\
accordance {version} — XMPP stanza router daemon

USAGE:
    accordance [OPTIONS]

OPTIONS:
    --config <PATH>           TOML configuration file
    --domain <DOMAIN>         Primary domain served (default: example.com)
    --listen <ADDR|none>      TCP listen address, or 'none' for Unix-only (default: 127.0.0.1:5347 unless --listen-unix is set)
    --listen-unix <PATH>      Optional Unix domain socket path for local edges
    --unix-mode <OCTAL>       Optional Unix socket permissions (e.g. 0660)
    --upstream <ADDR>         Optional upstream parent router address
    --upstream-sni <NAME>     Optional TLS server name for upstream connection
    --encoding <xml|exi>      Outbound wire encoding (default: xml)
    --framing-ns <URI>        Override outbound framing namespace (RFC 7395 default)
    --interest-ns <URI>       Override outbound interest namespace (urn:xmpp:interest:0 default)
    --max-frame-size <BYTES>  Maximum frame size in bytes (default: {max_frame})
    --outbound-queue-capacity <N>
                              Bounded outbound frame queue per peer (default: {out_cap})
    --keepalive-secs <SECS>   Optional zero-length keepalive interval in seconds (0 = disabled)
    --grammar <PATH>          Optional .exig grammar file for EXI streams
    --ca <PATH>               Internal CA PEM certificate (enables mTLS)
    --cert <PATH>             Instance leaf PEM certificate
    --key <PATH>              Instance leaf PEM private key
    -h, --help                Print help information
    -V, --version             Print version information",
        version = env!("CARGO_PKG_VERSION"),
        max_frame = DEFAULT_MAX_FRAME_SIZE,
        out_cap = DEFAULT_OUTBOUND_QUEUE_CAPACITY,
    );
}

fn build_server_config(cli: CliArgs) -> Result<ServerConfig, String> {
    let file_cfg = match &cli.config {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
            toml::from_str::<FileConfig>(&text)
                .map_err(|e| format!("failed to parse TOML {}: {e}", path.display()))?
        }
        None => FileConfig::default(),
    };

    let domain = cli
        .domain
        .or(file_cfg.domain)
        .unwrap_or_else(|| "example.com".to_owned());
    let unix_listen_path = cli.listen_unix.or(file_cfg.listen_unix);
    let unix_socket_mode = match cli.unix_mode.or(file_cfg.unix_mode) {
        Some(raw) => {
            let trimmed = raw.trim().trim_start_matches("0o");
            Some(
                u32::from_str_radix(trimmed, 8)
                    .map_err(|e| format!("invalid octal unix_mode {raw:?}: {e}"))?,
            )
        }
        None => None,
    };

    let listen_addr: Option<SocketAddr> = match cli.listen.or(file_cfg.listen) {
        Some(raw) if raw.trim().eq_ignore_ascii_case("none") => None,
        Some(raw) => Some(
            raw.parse()
                .map_err(|e| format!("invalid listen address {raw:?}: {e}"))?,
        ),
        None if unix_listen_path.is_some() => None,
        None => Some("127.0.0.1:5347".parse().expect("valid default socket addr")),
    };

    let upstream_addr = match cli.upstream.or(file_cfg.upstream) {
        Some(raw) => Some(
            raw.parse::<SocketAddr>()
                .map_err(|e| format!("invalid upstream address {raw:?}: {e}"))?,
        ),
        None => None,
    };
    let upstream_server_name = cli.upstream_sni.or(file_cfg.upstream_sni);
    let max_frame_size = cli
        .max_frame_size
        .or(file_cfg.max_frame_size)
        .unwrap_or(DEFAULT_MAX_FRAME_SIZE);
    let outbound_queue_capacity = cli
        .outbound_queue_capacity
        .or(file_cfg.outbound_queue_capacity)
        .unwrap_or(DEFAULT_OUTBOUND_QUEUE_CAPACITY)
        .max(1);
    let keepalive_interval = cli
        .keepalive_secs
        .or(file_cfg.keepalive_secs)
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    let encoding = cli
        .encoding
        .or(file_cfg.encoding)
        .unwrap_or(WireEncoding::Xml);

    let mut namespaces = file_cfg.namespaces.unwrap_or_default();
    if let Some(uri) = cli.framing_ns {
        namespaces.framing = uri;
    }
    if let Some(uri) = cli.interest_ns {
        namespaces.interest = uri;
    }

    let exi_codec = match cli.grammar.or(file_cfg.grammar) {
        Some(path) => ExiCodecConfig::from_exig_file(&path)
            .map_err(|e| format!("failed to load grammar {}: {e}", path.display()))?,
        None => ExiCodecConfig::default(),
    };

    let tls_paths = match (cli.ca, cli.cert, cli.key) {
        (Some(ca_cert), Some(cert), Some(key)) => Some(TlsPaths { ca_cert, cert, key }),
        (None, None, None) => file_cfg.tls,
        _ => {
            return Err("mTLS requires all three of --ca, --cert, and --key".to_owned());
        }
    };
    let tls = match tls_paths {
        Some(paths) => Some(TlsMaterial::from_paths(&paths).map_err(|e| e.to_string())?),
        None => None,
    };

    let acl = match file_cfg.acl {
        Some(policy) => policy,
        None if tls.is_some() => AclPolicy::from_rules(Vec::new()),
        None => AclPolicy::allow_all(),
    };

    Ok(ServerConfig {
        domain,
        listen_addr,
        unix_listen_path,
        unix_socket_mode,
        upstream_addr,
        upstream_server_name,
        max_frame_size,
        outbound_queue_capacity,
        keepalive_interval,
        encoding,
        namespaces,
        exi_codec,
        tls,
        acl,
    })
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    let cfg = match build_server_config(cli) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    let local = tokio::task::LocalSet::new();
    let result = local.block_on(&runtime, async move {
        let domain = cfg.domain.clone();
        let encoding = cfg.encoding;
        let mtls = cfg.tls.is_some();
        let unix_path = cfg.unix_listen_path.clone();
        let server = RouterServer::bind(cfg).await?;
        tracing::info!(
            domain = %domain,
            addr = ?server.local_addr(),
            unix = ?unix_path,
            encoding = %encoding,
            mtls,
            "accordance router listening"
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm =
                    signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            tracing::info!("shutdown signal received");
            let _ = shutdown_tx.send(());
        });

        server.run(shutdown_rx).await
    });

    if let Err(err) = result {
        eprintln!("fatal: {err}");
        std::process::exit(1);
    }
}
