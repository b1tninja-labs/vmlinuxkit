//! Runs the built `vmlinuxkit` binary. Rows not built yet are `#[ignore]` stubs and are never deleted.
#![allow(clippy::doc_markdown, clippy::cast_possible_truncation)]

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

    // Absent facts are null, not missing keys: a protocol 2.00 setup header has none of these fields, and an
    // EFI stub whose section table is cut off has no sections.
    let mut b = vec![0u8; 0x800];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x40;
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x46..0x48].copy_from_slice(&0xffffu16.to_le_bytes()); // NumberOfSections past the limit
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x0200u16.to_le_bytes());
    let f = scratch("old.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "\"relocatable\":null",
        "\"version\":null,\"pref_address\":null,\"kernel_64\":null,\"efi_handover_64\":null",
        "\"entry_rva\":null,\"sections\":null}",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_arm_zimage() {
    let mut b = vec![0u8; 0x100];
    b[0x24..0x28].copy_from_slice(&0x016f_2818u32.to_le_bytes());
    b[0x2c..0x30].copy_from_slice(&0x100u32.to_le_bytes());
    b[0x30..0x34].copy_from_slice(&0x0403_0201u32.to_le_bytes());
    // A devicetree appended at the end word: magic and a 40-byte size.
    b.extend_from_slice(&0xd00d_feedu32.to_be_bytes());
    b.extend_from_slice(&40u32.to_be_bytes());
    b.resize(0x128, 0);
    let f = scratch("z.img", &b);
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("\"kind\":\"arm-zimage\",\"arch\":\"arm\",\"bits\":32"),
        "{out}"
    );
    assert!(
        out.contains("\"arm_zimage\":{\"era\":\"3.17-to-4.14\",\"be8\":false,\"start\":\"0x0\",\"end\":\"0x100\",\"table_offset\":null,\"appended_dtb\":{\"offset\":256,\"length\":40}}"),
        "{out}"
    );
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("ARM Linux kernel boot image (zImage)"),
        "{out}"
    );
    assert!(out.contains("kernel 3.17 to 4.14, 0x0 to 0x100"), "{out}");
    assert!(
        out.contains("appended devicetree: at 0x100, 40 bytes"),
        "{out}"
    );
}

#[test]
fn cli_zboot() {
    let mut b = vec![0u8; 0x80];
    b[..8].copy_from_slice(b"MZ\0\0zimg");
    b[8..12].copy_from_slice(&0x80u32.to_le_bytes());
    b[12..16].copy_from_slice(&8u32.to_le_bytes());
    b[0x18..0x1c].copy_from_slice(b"gzip");
    b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
    b.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0x10, 0, 0, 0]);
    let f = scratch("zb.efi", &b);
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("\"kind\":\"efi-zboot\",\"arch\":\"arm64\""),
        "{out}"
    );
    assert!(
        out.contains("\"zboot\":{\"compression\":\"gzip\",\"payload_offset\":128,\"payload_size\":8,\"uncompressed_size\":16}"),
        "{out}"
    );
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains("zboot: gzip kernel, 8 bytes at 0x80"), "{out}");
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

/// Files over 256 MiB are refused. The file is sparse: only its length is set.
fn cli_hostile_size_cap() {
    let p = scratch("big.bin", b"");
    let f = std::fs::File::options().write(true).open(&p).unwrap();
    f.set_len((256 << 20) + 1).unwrap();
    drop(f);
    let o = run(&[p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(o.stdout, [] as [u8; 0]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("larger than 256 MiB"), "{err}");
}

#[test]
fn cli_hostile() {
    cli_hostile_size_cap();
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

/// A 64-bit little-endian ELF with one PT_LOAD, one PT_NOTE holding a GNU build id and a `Linux` salt note,
/// and a kernel banner in the file body.
fn vmlinux_elf() -> Vec<u8> {
    let banner = b"Linux version 6.1.0-t (b@h) (gcc 12, ld 2.40) #5 SMP PREEMPT_DYNAMIC Mon Jan  1 00:00:00 UTC 2024\n\0";
    let mut notes = Vec::new();
    for (name, kind, desc) in [
        (&b"GNU\0"[..], 3u32, &[0xab_u8; 4][..]),
        (&b"Linux\0"[..], 0x100, &b"salty\0"[..]),
    ] {
        for w in [name.len() as u32, desc.len() as u32, kind] {
            notes.extend_from_slice(&w.to_le_bytes());
        }
        notes.extend_from_slice(name);
        while notes.len() % 4 != 0 {
            notes.push(0);
        }
        notes.extend_from_slice(desc);
        while notes.len() % 4 != 0 {
            notes.push(0);
        }
    }
    let notes_at = 64 + 2 * 56;
    let banner_at = notes_at + notes.len();
    let mut b = vec![0u8; banner_at + banner.len()];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[16] = 2;
    b[18] = 62;
    b[24..32].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
    // PT_LOAD, R+X, covering the banner.
    let p = 64;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
    b[p + 24..p + 32].copy_from_slice(&0x100_0000u64.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(banner_at as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(banner_at as u64).to_le_bytes());
    // PT_NOTE.
    let p = 64 + 56;
    b[p..p + 4].copy_from_slice(&4u32.to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(notes_at as u64).to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(notes.len() as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&4u64.to_le_bytes());
    b[notes_at..banner_at].copy_from_slice(&notes);
    b[banner_at..].copy_from_slice(banner);
    b
}

#[test]
fn cli_vmlinux_json() {
    let f = scratch("vm.elf", &vmlinux_elf());
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(out.lines().count(), 1);
    for want in [
        r#""vmlinux":{"link_base":{"vaddr":"0xffffffff81000000","paddr":"0x1000000"}"#,
        r#""flags":5}]"#,
        r#"{"name":"GNU","type":3,"known":"gnu-build-id","desc_len":4,"desc":"abababab","build_id":"abababab"}"#,
        r#"{"name":"Linux","type":256,"known":"linux-build-salt","desc_len":6,"desc":"73616c747900","salt":"salty"}"#,
        r#""banner":{"method":"heuristic","offset":"#,
        r#""release":"6.1.0-t","user":"b","host":"h","compiler":"gcc 12","linker":"ld 2.40","build_number":5,"smp":true,"preempt":"dynamic","complete":true,"timestamp":"Mon Jan  1 00:00:00 UTC 2024"}"#,
        r#""issue":null}"#,
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_vmlinux_text() {
    let f = scratch("vm2.elf", &vmlinux_elf());
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    for want in [
        "link base: virtual 0xffffffff81000000, physical 0x1000000",
        "load segments: 1",
        "note: GNU type 0x3: build id abababab",
        "note: Linux type 0x100: build salt \"salty\"",
        "release: 6.1.0-t",
        "build number: 5",
        "build flags: SMP PREEMPT_DYNAMIC",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_new_blocks_only_when_present() {
    // The first-slice output of an arm64 image has none of the optional blocks.
    let f = scratch("c.img", &arm64());
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    for absent in [
        "\"riscv\"",
        "\"fdt\"",
        "\"uimage\"",
        "\"vmlinux\"",
        "\"banner\"",
    ] {
        assert!(!out.contains(absent), "{absent} in {out}");
    }
    // RISC-V: version word 0x0002_0000 is 2.0 under the header's major/minor split.
    let mut r = vec![0u8; 64];
    r[0x20..0x24].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    r[0x38..0x3c].copy_from_slice(&0x0543_5352u32.to_le_bytes());
    r[0x10..0x18].copy_from_slice(&0x2000u64.to_le_bytes());
    let f = scratch("r.img", &r);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains(r#""riscv":{"version":"0.2","#), "{out}");
    assert!(out.contains(r#""image_size":8192"#), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("RISC-V header: version 0.2"), "{out}");
}

#[test]
fn cli_x86_blocks() {
    // A minimal protocol 2.15 setup header with the loader byte 0x70 (GRUB, version 0), the 64-bit handover
    // flag and a handover offset. Offsets are from the boot protocol field table.
    let mut b = vec![0u8; 0x2000];
    b[0x1f1] = 4;
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    b[0x210] = 0x70;
    b[0x236..0x238].copy_from_slice(&0x0009u16.to_le_bytes()); // kernel_64 and efi_handover_64
    b[0x264..0x268].copy_from_slice(&0x1000u32.to_le_bytes());
    let f = scratch("x.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""loader":{"type_of_loader":112,"undefined":false,"id":7,"name":"GRUB","version":0}"#
        ),
        "{out}"
    );
    assert!(
        out.contains(r#""efi_handover":{"entry_32":null,"entry_64":"0x1200"}"#),
        "{out}"
    );
    assert!(out.contains(r#""kernel_info":null"#), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains("boot loader: GRUB (id 0x7, version 0x0)"),
        "{out}"
    );
    assert!(out.contains("EFI handover 64-bit entry: +0x1200"), "{out}");

    // The same image at rest, as a build leaves it: no loader wrote the header, so none is named.
    b[0x210] = 0;
    let f = scratch("at-rest.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""loader":{"type_of_loader":0,"undefined":false,"id":null,"name":null,"version":null}"#
        ),
        "{out}"
    );
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("boot loader: not set"), "{out}");
    assert!(!out.contains("LILO"), "{out}");
}

#[test]
fn cli_notes_amplification() {
    // 1000 PT_NOTE headers over one region of 1000 empty notes: a small file that asked for a million notes.
    let (headers, region) = (1000usize, 12_000usize);
    let at = 64 + 56 * headers;
    let mut b = vec![0u8; at + region];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 2;
    b[18] = 62;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(headers as u16).to_le_bytes());
    for i in 0..headers {
        let p = 64 + 56 * i;
        b[p] = 4;
        b[p + 8..p + 16].copy_from_slice(&(at as u64).to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&(region as u64).to_le_bytes());
    }
    let f = scratch("amp.elf", &b);
    let o = run(&[f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.len() < 200_000, "{} bytes of output", out.len());
    assert!(out.contains("\"notes_truncated\":true"), "no mark");
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.len() < 100_000, "{} bytes of output", out.len());
    assert!(out.contains("warning: notes truncated"), "no mark");
}

/// Names and strings come from the image: none of them may reach the terminal as a control character.
#[test]
fn cli_control_characters_escaped() {
    let mut uimage = vec![0u8; 64];
    uimage[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    let name = b"\x1b[2J\x1b[31mX\nok: \xc2\x9b\x7f";
    uimage[32..32 + name.len()].copy_from_slice(name);

    // The vmlinux of the other tests, with an escape in a note name and in the build salt.
    let mut elf = vmlinux_elf();
    let at = |b: &[u8], w: &[u8]| b.windows(w.len()).position(|x| x == w).unwrap();
    let gnu = at(&elf, b"GNU\0");
    elf[gnu] = 0x1b;
    let salty = at(&elf, b"salty");
    elf[salty] = 0x1b;

    // An x86 version string.
    let mut x86 = vec![0u8; 0x2000];
    x86[0x1f1] = 4;
    x86[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    x86[0x202..0x206].copy_from_slice(b"HdrS");
    x86[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    x86[0x20e..0x210].copy_from_slice(&0x400u16.to_le_bytes());
    x86[0x600..0x607].copy_from_slice(b"6.1\x1b]0;");

    for (name, image) in [("esc.uimage", uimage), ("esc.elf", elf), ("esc.x86", x86)] {
        let f = scratch(name, &image);
        for flag in ["--text", "--json"] {
            let o = run(&[flag, f.to_str().unwrap()]);
            let out = String::from_utf8(o.stdout).unwrap();
            let raw: Vec<char> = out
                .chars()
                .filter(|&c| c.is_control() && c != '\n')
                .collect();
            assert!(raw.is_empty(), "{name} {flag}: {raw:?}");
            assert!(
                out.contains("1b") || out.contains("x1b"),
                "{name} {flag}: {out}"
            );
        }
    }
    let f = scratch("esc2.uimage", &{
        let mut u = vec![0u8; 64];
        u[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        u[32..35].copy_from_slice(b"a\nb");
        u
    });
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains(r#"name "a\x0ab""#), "{out}");
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn cli_non_unicode_file_name() {
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[b'n'.into(), 0xd800, b'n'.into()])
    };
    #[cfg(target_os = "linux")]
    let name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'n', 0xff, b'n'])
    };
    let dir = scratch("seed", b"").parent().unwrap().to_path_buf();
    let path = dir.join(name);
    std::fs::write(&path, arm64()).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_vmlinuxkit"))
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8(o.stdout).unwrap().contains("arm64-image"));
}
