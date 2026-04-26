use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;

fn default_listen() -> SocketAddrSpec {
	SocketAddrSpec {
		addr: "127.0.0.1".into(),
		port: 8443,
	}
}

fn default_cgroup() -> String {
	"/sys/fs/cgroup".into()
}

fn default_targets() -> Vec<u16> {
	vec![80, 443]
}

#[derive(Debug, Deserialize, Clone)]
pub struct SocketAddrSpec {
	pub addr: String,
	pub port: u16,
}

impl SocketAddrSpec {
	pub fn resolve(&self) -> Result<SocketAddr> {
		let sa: SocketAddr = format!("{}:{}", self.addr, self.port)
			.parse()
			.with_context(|| format!("invalid listen address {}:{}", self.addr, self.port))?;
		Ok(sa)
	}
}

#[derive(Debug, Deserialize, Clone)]
pub struct Exclusions {
	#[serde(default = "default_true")]
	pub use_builtin_private: bool,
	#[serde(default = "default_true")]
	pub use_builtin_local: bool,
	#[serde(default)]
	pub extra_cidrs: Vec<String>,
}

fn default_true() -> bool {
	true
}

impl Default for Exclusions {
	fn default() -> Self {
		Self {
			use_builtin_private: true,
			use_builtin_local: true,
			extra_cidrs: vec![],
		}
	}
}

#[derive(Debug, Deserialize, Clone)]
pub struct AppConfig {
	#[serde(default = "default_listen")]
	pub listen: SocketAddrSpec,
	#[serde(default = "default_cgroup")]
	pub cgroup_path: String,
	#[serde(default = "default_targets")]
	pub target_ports: Vec<u16>,
	#[serde(default)]
	pub exclusions: Exclusions,
	/// Endpoints that are already explicit forward proxies (host:port or ip:port).
	/// Optional entry without port matches any destination port on that IP.
	#[serde(default)]
	pub explicit_proxies: Vec<String>,
}

impl AppConfig {
	pub fn load(path: &Path) -> Result<Self> {
		let raw = fs::read_to_string(path)
			.with_context(|| format!("read config {}", path.display()))?;
		let c: AppConfig = serde_yaml::from_str(&raw).context("parse yaml")?;
		Ok(c)
	}

	pub fn exclusion_nets(&self) -> Result<Vec<IpNet>> {
		let mut out: Vec<IpNet> = vec![];
		if self.exclusions.use_builtin_private {
			for s in builtin_private_cidrs() {
				out.push(parse_net(s)?);
			}
		}
		if self.exclusions.use_builtin_local {
			for s in builtin_local_cidrs() {
				out.push(parse_net(s)?);
			}
		}
		for s in &self.exclusions.extra_cidrs {
			out.push(parse_net(s)?);
		}
		Ok(out)
	}

	pub fn explicit_proxy_entries(&self) -> Result<Vec<ExplicitProxy>> {
		let mut v = vec![];
		for line in &self.explicit_proxies {
			let line = line.trim();
			if line.is_empty() {
				continue;
			}
			v.push(parse_explicit_proxy(line)?);
		}
		Ok(v)
	}
}

#[derive(Debug, Clone)]
pub enum ExplicitProxy {
	Exact { ip: IpAddr, port: u16 },
	AnyPort { ip: IpAddr },
}

fn parse_net(s: &str) -> Result<IpNet> {
	if let Ok(n) = s.parse::<Ipv4Net>() {
		return Ok(IpNet::V4(n));
	}
	if let Ok(n) = s.parse::<Ipv6Net>() {
		return Ok(IpNet::V6(n));
	}
	Err(anyhow!("invalid CIDR: {s}"))
}

fn parse_explicit_proxy(line: &str) -> Result<ExplicitProxy> {
	if let Ok(sock) = line.parse::<SocketAddr>() {
		return Ok(ExplicitProxy::Exact {
			ip: sock.ip(),
			port: sock.port(),
		});
	}
	// host:port or ip:port (resolve host)
	if let Some((host, port_s)) = line.rsplit_once(':') {
		if !port_s.is_empty() && port_s.chars().all(|c| c.is_ascii_digit()) {
			let port: u16 = port_s.parse().with_context(|| format!("bad port in {line}"))?;
			let ip = resolve_first_ip(host)?;
			return Ok(ExplicitProxy::Exact { ip, port });
		}
	}
	let ip = resolve_first_ip(line)?;
	Ok(ExplicitProxy::AnyPort { ip })
}

fn resolve_first_ip(host: &str) -> Result<IpAddr> {
	let mut it = (host, 0)
		.to_socket_addrs()
		.with_context(|| format!("resolve {host}"))?;
	it.next()
		.map(|s| s.ip())
		.ok_or_else(|| anyhow!("no addresses for {host}"))
}

#[derive(Debug, Clone)]
pub enum IpNet {
	V4(Ipv4Net),
	V6(Ipv6Net),
}

fn builtin_private_cidrs() -> &'static [&'static str] {
	&[
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"fc00::/7",
		"fe80::/10",
	]
}

fn builtin_local_cidrs() -> &'static [&'static str] {
	&["127.0.0.0/8", "::1/128"]
}
