use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
	let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
	let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
	let bpf_src = manifest_dir.join("bpf/redirect.bpf.c");
	let bpf_obj = out_dir.join("redirect.bpf.o");

	println!("cargo:rerun-if-changed={}", bpf_src.display());
	println!("cargo:rerun-if-changed={}", manifest_dir.join("bpf/bpf_helper_defs.h").display());
	println!("cargo:rerun-if-changed={}", manifest_dir.join("bpf/bpf_helpers_mini.h").display());

	let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
		Ok("x86_64") => "x86",
		Ok("aarch64") => "arm64",
		Ok("riscv64") => "riscv",
		Ok(s) => {
			println!("cargo:warning=unknown arch {s}, assuming x86 for BPF");
			"x86"
		}
		Err(_) => "x86",
	};

	let inc = manifest_dir.join("bpf");
	let status = Command::new("clang")
		.args([
			"-g",
			"-O2",
			"-target",
			"bpf",
			"-Wall",
			"-fno-stack-protector",
			"-funsigned-char",
			"-fno-strict-aliasing",
			&format!("-D__TARGET_ARCH_{}", arch),
			"-I",
			inc.to_str().expect("utf8 path"),
			"-c",
			bpf_src.to_str().expect("utf8 path"),
			"-o",
			bpf_obj.to_str().expect("utf8 path"),
		])
		.status()
		.expect("failed to run clang (install LLVM/Clang with BPF target)");

	if !status.success() {
		panic!("clang failed compiling bpf/redirect.bpf.c");
	}
}
