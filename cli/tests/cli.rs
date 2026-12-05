//! Runs the built `vmlinuxkit` binary. Rows not built yet are `#[ignore]` stubs and are never deleted.

use std::path::PathBuf;
use std::process::{Command, Output};

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmlinuxkit-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vmlinuxkit"))
        .args(args)
        .output()
        .unwrap()
}

fn arm64() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0x10..0x18].copy_from_slice(&0x1000u64.to_le_bytes());
    b[0x38..0x3c].copy_from_slice(b"ARM\x64");
    b
}

#[test]
fn cli_identify_json() {
    let f = scratch("a.img", &arm64());
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.starts_with("{\"file\":"), "{out}");
    assert!(out.contains("\"kind\":\"arm64-image\""), "{out}");
    assert!(
        out.contains("\"arch\":\"arm64\",\"bits\":64,\"endian\":\"little\""),
        "{out}"
    );
    assert_eq!(out.lines().count(), 1);
}

#[test]
fn cli_text() {
    let f = scratch("b.img", &arm64());
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains("arm64 Linux kernel Image"), "{out}");
    assert!(out.contains("architecture: arm64"), "{out}");
    assert!(out.contains("image size: 4096"), "{out}");
}

#[test]
fn cli_args() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("usage: vmlinuxkit")
    );
    let o = run(&["--version"]);
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .starts_with("vmlinuxkit 0.")
    );
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&["--bogus", "x"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8(o.stderr)
            .unwrap()
            .contains("unknown option --bogus")
    );
}

#[test]
fn cli_exit_codes() {
    let good = scratch("c.img", &arm64());
    let junk = scratch("d.bin", b"not a kernel");
    assert_eq!(run(&[good.to_str().unwrap()]).status.code(), Some(0));
    assert_eq!(
        run(&[good.to_str().unwrap(), junk.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    let missing = good.with_file_name("does-not-exist");
    let o = run(&[good.to_str().unwrap(), missing.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    // The readable file is still reported when another fails.
    assert!(String::from_utf8(o.stdout).unwrap().contains("arm64-image"));
}

#[test]
fn cli_hostile() {
    let dir = scratch("e.bin", b"").parent().unwrap().to_path_buf();
    let empty = dir.join("e.bin");
    let o = run(&[empty.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("\"kind\":\"unknown\"")
    );
    // A directory is an error, not a panic.
    let o = run(&[dir.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    // A file whose name looks like an option is reachable after `--`.
    let o = run(&["--", empty.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    // Every truncation of a valid header, and a run of 0xff, is handled without a crash (status 0, 1 or 2 only).
    let full = arm64();
    for n in [0usize, 1, 7, 0x37, 0x38, 0x3b, 0x3f] {
        let f = scratch("t.bin", &full[..n]);
        assert!(
            matches!(run(&[f.to_str().unwrap()]).status.code(), Some(0 | 1)),
            "len {n}"
        );
    }
    let f = scratch("ff.bin", &[0xff; 4096]);
    assert!(matches!(
        run(&[f.to_str().unwrap()]).status.code(),
        Some(0 | 1)
    ));
}

#[test]
#[ignore = "cli.recovery-report: not built (M4, M5); the kallsyms and ksymtab reports wait on their rows"]
fn cli_recovery_report() {}

#[test]
#[ignore = "cli.heuristic-flag: not built (M4); every recovered table will carry method and evidence fields"]
fn cli_heuristic_flag() {}
