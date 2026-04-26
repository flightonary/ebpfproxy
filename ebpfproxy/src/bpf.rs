use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use bytemuck::{Pod, Zeroable};
use ipnet::Ipv4Net;
use libbpf_rs::{MapCore, MapFlags, MapMut, Object, ObjectBuilder, ProgramMut};
use nix::unistd::getpid;

use crate::config::{AppConfig, ExplicitProxy, IpNet};

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct ProxyCfg {
	proxy_tgid: u32,
	relay_ip4: u32,
	relay_port_u32: u32,
	relay_ip6: [u32; 4],
	n_targets: u32,
	relay_is_ipv6: u32,
	_pad: u32,
	target_ports: [u32; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Lpm4 {
	prefixlen: u32,
	addr: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Lpm6 {
	prefixlen: u32,
	addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Ep4Key {
	addr: u32,
	port: u16,
	_pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Ep6Key {
	addr: [u32; 4],
	port: u16,
	_pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub struct OrigDst {
	pub af: u32,
	pub daddr4: u32,
	pub daddr6: [u32; 4],
	pub dport: u16,
	pub _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Tuple4 {
	cip: u32,
	cport: u16,
	_pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct Tuple6 {
	cip6: [u32; 4],
	cport: u16,
	_pad: u16,
}

pub struct RedirectLinks {
	_cgroup: OwnedFd,
	_links: Vec<libbpf_rs::Link>,
}

pub fn load_and_attach(cfg: &AppConfig) -> Result<(Object, RedirectLinks)> {
	let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/redirect.bpf.o"));
	let mut obj = ObjectBuilder::default()
		.open_memory(bytes)
		.context("open bpf object")?
		.load()
		.context("load bpf object")?;

	populate_maps(&mut obj, cfg)?;

	let cgroup_fd = open_dir_fd(Path::new(&cfg.cgroup_path))?;
	let mut links = vec![];

	let connect4 = prog_mut_by_name(&obj, "ebpfproxy_connect4")
		.ok_or_else(|| anyhow!("missing prog ebpfproxy_connect4"))?;
	links.push(
		connect4
			.attach_cgroup(cgroup_fd.as_raw_fd())
			.context("attach cgroup/connect4")?,
	);

	let connect6 = prog_mut_by_name(&obj, "ebpfproxy_connect6")
		.ok_or_else(|| anyhow!("missing prog ebpfproxy_connect6"))?;
	links.push(
		connect6
			.attach_cgroup(cgroup_fd.as_raw_fd())
			.context("attach cgroup/connect6")?,
	);

	let sockops = prog_mut_by_name(&obj, "ebpfproxy_sockops")
		.ok_or_else(|| anyhow!("missing prog ebpfproxy_sockops"))?;
	links.push(
		sockops
			.attach_cgroup(cgroup_fd.as_raw_fd())
			.context("attach cgroup/sock_ops")?,
	);

	Ok((
		obj,
		RedirectLinks {
			_cgroup: cgroup_fd,
			_links: links,
		},
	))
}

fn open_dir_fd(path: &Path) -> Result<OwnedFd> {
	let f = OpenOptions::new()
		.read(true)
		.open(path)
		.with_context(|| format!("open cgroup path {}", path.display()))?;
	Ok(unsafe { OwnedFd::from_raw_fd(f.into_raw_fd()) })
}

fn populate_maps(obj: &mut Object, cfg: &AppConfig) -> Result<()> {
	let listen = cfg.listen.resolve()?;
	let relay_is_ipv6 = matches!(listen, std::net::SocketAddr::V6(_));

	let relay_ip4 = match listen {
		std::net::SocketAddr::V4(v4) => u32::from_be_bytes(v4.ip().octets()),
		std::net::SocketAddr::V6(v6) => {
			if let Some(v4) = v6.ip().to_ipv4_mapped() {
				u32::from_be_bytes(v4.octets())
			} else {
				return Err(anyhow!(
					"listen IPv6 must be ::ffff:x.x.x.x or configure IPv4 listen for this MVP"
				));
			}
		}
	};

	let relay_ip6_words = match listen {
		std::net::SocketAddr::V4(v4) => ipv6_words(&v4.ip().to_ipv6_mapped()),
		std::net::SocketAddr::V6(v6) => ipv6_words(v6.ip()),
	};

	let relay_port_u32 = u32::from(listen.port().to_be());

	let mut target_ports = [0u32; 16];
	let n = cfg.target_ports.len().min(16);
	for (i, p) in cfg.target_ports.iter().take(16).enumerate() {
		target_ports[i] = u32::from(p.to_be());
	}

	let pc = ProxyCfg {
		proxy_tgid: getpid().as_raw() as u32,
		relay_ip4,
		relay_port_u32,
		relay_ip6: relay_ip6_words,
		n_targets: n as u32,
		relay_is_ipv6: relay_is_ipv6 as u32,
		_pad: 0,
		target_ports,
	};

	let cfg_map = map_mut_by_name(obj, "cfg_map")
		.ok_or_else(|| anyhow!("missing map cfg_map"))?;
	let k0 = 0u32.to_ne_bytes();
	cfg_map
		.update(&k0, bytemuck::bytes_of(&pc), MapFlags::ANY)
		.context("update cfg_map")?;

	let v = 1u8;
	for net in cfg.exclusion_nets()? {
		match net {
			IpNet::V4(n) => {
				let mut ex4 =
					map_mut_by_name(obj, "exclude4").ok_or_else(|| anyhow!("missing map exclude4"))?;
				insert_lpm4(&mut ex4, n, v)?;
			}
			IpNet::V6(n) => {
				let mut ex6 =
					map_mut_by_name(obj, "exclude6").ok_or_else(|| anyhow!("missing map exclude6"))?;
				insert_lpm6(&mut ex6, n, v)?;
			}
		}
	}

	for ep in cfg.explicit_proxy_entries()? {
		match ep {
			ExplicitProxy::Exact { ip, port } => match ip {
				std::net::IpAddr::V4(a) => {
					let e4 = map_mut_by_name(obj, "explicit4")
						.ok_or_else(|| anyhow!("missing map explicit4"))?;
					let key = Ep4Key {
						addr: u32::from_be_bytes(a.octets()),
						port: port.to_be(),
						_pad: 0,
					};
					e4.update(
						bytemuck::bytes_of(&key),
						&v.to_ne_bytes()[..1],
						MapFlags::ANY,
					)?;
				}
				std::net::IpAddr::V6(a) => {
					let e6 = map_mut_by_name(obj, "explicit6")
						.ok_or_else(|| anyhow!("missing map explicit6"))?;
					let key = Ep6Key {
						addr: ipv6_words(&a),
						port: port.to_be(),
						_pad: 0,
					};
					e6.update(
						bytemuck::bytes_of(&key),
						&v.to_ne_bytes()[..1],
						MapFlags::ANY,
					)?;
				}
			},
			ExplicitProxy::AnyPort { ip } => match ip {
				std::net::IpAddr::V4(a) => {
					let e4 = map_mut_by_name(obj, "explicit4")
						.ok_or_else(|| anyhow!("missing map explicit4"))?;
					let key = Ep4Key {
						addr: u32::from_be_bytes(a.octets()),
						port: 0,
						_pad: 0,
					};
					e4.update(
						bytemuck::bytes_of(&key),
						&v.to_ne_bytes()[..1],
						MapFlags::ANY,
					)?;
				}
				std::net::IpAddr::V6(a) => {
					let e6 = map_mut_by_name(obj, "explicit6")
						.ok_or_else(|| anyhow!("missing map explicit6"))?;
					let key = Ep6Key {
						addr: ipv6_words(&a),
						port: 0,
						_pad: 0,
					};
					e6.update(
						bytemuck::bytes_of(&key),
						&v.to_ne_bytes()[..1],
						MapFlags::ANY,
					)?;
				}
			},
		}
	}

	let _ = (OrigDst::zeroed(), Tuple4::zeroed(), Tuple6::zeroed());
	Ok(())
}

fn ipv6_words(ip: &std::net::Ipv6Addr) -> [u32; 4] {
	let o = ip.octets();
	[
		u32::from_be_bytes(o[0..4].try_into().unwrap()),
		u32::from_be_bytes(o[4..8].try_into().unwrap()),
		u32::from_be_bytes(o[8..12].try_into().unwrap()),
		u32::from_be_bytes(o[12..16].try_into().unwrap()),
	]
}

fn insert_lpm4(map: &mut MapMut<'_>, net: Ipv4Net, value: u8) -> Result<()> {
	let key = Lpm4 {
		prefixlen: net.prefix_len() as u32,
		addr: net.network().octets(),
	};
	map.update(
		bytemuck::bytes_of(&key),
		std::slice::from_ref(&value),
		MapFlags::ANY,
	)
	.with_context(|| format!("exclude4 insert {net}"))?;
	Ok(())
}

fn insert_lpm6(map: &mut MapMut<'_>, net: ipnet::Ipv6Net, value: u8) -> Result<()> {
	let key = Lpm6 {
		prefixlen: net.prefix_len() as u32,
		addr: net.network().octets(),
	};
	map.update(
		bytemuck::bytes_of(&key),
		std::slice::from_ref(&value),
		MapFlags::ANY,
	)
	.with_context(|| format!("exclude6 insert {net}"))?;
	Ok(())
}

pub fn lookup_orig_v4(obj: &Object, peer: std::net::SocketAddrV4) -> Result<Option<OrigDst>> {
	let map = map_by_name(obj, "tuple4_orig").ok_or_else(|| anyhow!("tuple4_orig"))?;
	let key = Tuple4 {
		cip: u32::from_be_bytes(peer.ip().octets()),
		cport: peer.port().to_be(),
		_pad: 0,
	};
	let got = map.lookup(bytemuck::bytes_of(&key), MapFlags::ANY)?;
	Ok(got.and_then(|bytes| bytemuck::try_pod_read_unaligned::<OrigDst>(bytes.as_ref()).ok()))
}

pub fn lookup_orig_v6(obj: &Object, peer: std::net::SocketAddrV6) -> Result<Option<OrigDst>> {
	let map = map_by_name(obj, "tuple6_orig").ok_or_else(|| anyhow!("tuple6_orig"))?;
	let key = Tuple6 {
		cip6: ipv6_words(peer.ip()),
		cport: peer.port().to_be(),
		_pad: 0,
	};
	let got = map.lookup(bytemuck::bytes_of(&key), MapFlags::ANY)?;
	Ok(got.and_then(|bytes| bytemuck::try_pod_read_unaligned::<OrigDst>(bytes.as_ref()).ok()))
}

pub fn delete_tuple_v4(obj: &Object, peer: std::net::SocketAddrV4) -> Result<()> {
	let map = map_by_name(obj, "tuple4_orig").ok_or_else(|| anyhow!("tuple4_orig"))?;
	let key = Tuple4 {
		cip: u32::from_be_bytes(peer.ip().octets()),
		cport: peer.port().to_be(),
		_pad: 0,
	};
	let _ = map.delete(bytemuck::bytes_of(&key));
	Ok(())
}

pub fn delete_tuple_v6(obj: &Object, peer: std::net::SocketAddrV6) -> Result<()> {
	let map = map_by_name(obj, "tuple6_orig").ok_or_else(|| anyhow!("tuple6_orig"))?;
	let key = Tuple6 {
		cip6: ipv6_words(peer.ip()),
		cport: peer.port().to_be(),
		_pad: 0,
	};
	let _ = map.delete(bytemuck::bytes_of(&key));
	Ok(())
}

fn prog_mut_by_name<'a>(obj: &'a Object, name: &str) -> Option<ProgramMut<'a>> {
	obj.progs_mut().find(|p| p.name() == name)
}

fn map_mut_by_name<'a>(obj: &'a mut Object, name: &str) -> Option<MapMut<'a>> {
	obj.maps_mut().find(|m| m.name() == name)
}

fn map_by_name<'a>(obj: &'a Object, name: &str) -> Option<libbpf_rs::Map<'a>> {
	obj.maps().find(|m| m.name() == name)
}
