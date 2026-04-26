mod bpf;
mod config;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

use crate::bpf::{delete_tuple_v4, delete_tuple_v6, load_and_attach, lookup_orig_v4, lookup_orig_v6};
use crate::config::AppConfig;

#[derive(Parser, Debug)]
#[command(name = "ebpfproxy")]
struct Cli {
	#[arg(long, default_value = "ebpfproxy.yaml")]
	config: PathBuf,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
	tracing_subscriber::fmt()
		.with_env_filter(
			tracing_subscriber::EnvFilter::try_from_default_env()
				.unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
		)
		.init();

	let cli = Cli::parse();
	let cfg = AppConfig::load(&cli.config)
		.with_context(|| format!("load config {}", cli.config.display()))?;

	if !nix::unistd::geteuid().is_root() {
		warn!("ebpfproxy is intended to run as root (cgroup BPF attach + relay)");
	}

	let listen = cfg.listen.resolve()?;
	let (bpf_obj, _links) = load_and_attach(&cfg).context("load/attach bpf")?;
	let bpf = Arc::new(bpf_obj);

	let listener = TcpListener::from_std(std::net::TcpListener::bind(listen)?)?;
	info!(?listen, "relay listening; cgroup programs attached");

	let local = tokio::task::LocalSet::new();
	local
		.run_until(async move {
			loop {
				let (client, peer) = match listener.accept().await {
					Ok(x) => x,
					Err(e) => {
						error!("accept: {e:#}");
						continue;
					}
				};
				let bpf = Arc::clone(&bpf);
				let cfg = cfg.clone();
				tokio::task::spawn_local(async move {
					if let Err(e) = relay_session(bpf, cfg, client, peer).await {
						warn!(?peer, "session: {e:#}");
					}
				});
			}
		})
		.await;
	Ok(())
}

async fn relay_session(
	bpf: Arc<libbpf_rs::Object>,
	_cfg: AppConfig,
	mut client: TcpStream,
	peer: std::net::SocketAddr,
) -> Result<()> {
	let orig = wait_orig(&bpf, peer).await?;

	let upstream_addr = orig_to_socket_addr(&orig)?;
	info!(?peer, ?upstream_addr, "relay");

	let mut upstream = TcpStream::connect(upstream_addr)
		.await
		.with_context(|| format!("connect upstream {upstream_addr}"))?;

	match peer {
		std::net::SocketAddr::V4(v4) => {
			let _ = delete_tuple_v4(&bpf, v4);
		}
		std::net::SocketAddr::V6(v6) => {
			let _ = delete_tuple_v6(&bpf, v6);
		}
	}

	let _ = copy_bidirectional(&mut client, &mut upstream).await;
	Ok(())
}

async fn wait_orig(bpf: &libbpf_rs::Object, peer: std::net::SocketAddr) -> Result<bpf::OrigDst> {
	for _ in 0..25u8 {
		let got = match peer {
			std::net::SocketAddr::V4(v4) => lookup_orig_v4(bpf, v4)?,
			std::net::SocketAddr::V6(v6) => lookup_orig_v6(bpf, v6)?,
		};
		if let Some(o) = got {
			return Ok(o);
		}
		tokio::time::sleep(std::time::Duration::from_millis(1)).await;
	}
	Err(anyhow!(
		"missing orig tuple for {peer} (ensure cgroup/sock_ops is attached; kernel 5.x+)"
	))
}

fn orig_to_socket_addr(o: &bpf::OrigDst) -> Result<std::net::SocketAddr> {
	const AF_INET: u32 = 2;
	const AF_INET6: u32 = 10;
	let port = o.dport;
	match o.af {
		AF_INET => {
			let ip = std::net::Ipv4Addr::from_bits(o.daddr4);
			Ok(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
				ip, port,
			)))
		}
		AF_INET6 => {
			let octets = ipv6_octets_from_words(&o.daddr6);
			let ip = std::net::Ipv6Addr::from(octets);
			Ok(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
				ip, port, 0, 0,
			)))
		}
		_ => Err(anyhow!("unknown orig.af {}", o.af)),
	}
}

fn ipv6_octets_from_words(w: &[u32; 4]) -> [u8; 16] {
	let mut o = [0u8; 16];
	o[0..4].copy_from_slice(&w[0].to_be_bytes());
	o[4..8].copy_from_slice(&w[1].to_be_bytes());
	o[8..12].copy_from_slice(&w[2].to_be_bytes());
	o[12..16].copy_from_slice(&w[3].to_be_bytes());
	o
}
