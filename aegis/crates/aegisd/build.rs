//! Build script for `aegisd`: generates `vmlinux.h` from kernel BTF if missing
//! and compiles `src/bpf/aegis.bpf.c` into a Rust CO-RE skeleton.

use libbpf_cargo::SkeletonBuilder;
use std::env;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let bpf_dir = Path::new("src/bpf");
    let vmlinux_h = bpf_dir.join("vmlinux.h");
    let bpf_src = bpf_dir.join("aegis.bpf.c");

    if !vmlinux_h.exists() || vmlinux_h.metadata().map(|m| m.len() == 0).unwrap_or(true) {
        let out_file = File::create(&vmlinux_h)
        .expect("failed to create crates/aegisd/src/bpf/vmlinux.h");
        let status = Command::new("bpftool")
        .args([
            "btf",
            "dump",
            "file",
            "/sys/kernel/btf/vmlinux",
            "format",
            "c",
        ])
        .stdout(out_file)
        .status()
        .expect("failed to execute bpftool to generate vmlinux.h");
        assert!(status.success(), "bpftool failed to dump /sys/kernel/btf/vmlinux");
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let skel_out = out_dir.join("aegis.skel.rs");

    SkeletonBuilder::new()
    .source(&bpf_src)
    .clang_args(["-Isrc/bpf", "-Wno-unused-value", "-Wno-pointer-sign", "-Wno-compare-distinct-pointer-types"])
    .build_and_generate(&skel_out)
    .expect("failed to compile CO-RE BPF program src/bpf/aegis.bpf.c");

    println!("cargo:rerun-if-changed=src/bpf/aegis.bpf.c");
    println!("cargo:rerun-if-changed=src/bpf/vmlinux.h");
}
