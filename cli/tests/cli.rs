//! Runs the built `vmlinuxkit` binary. Rows not built yet are `#[ignore]` stubs and are never deleted.
#![allow(clippy::doc_markdown, clippy::cast_possible_truncation)]

// The emitters of the library's own tests: written from the format descriptions, never from the reader.
#[path = "../../tests/common/dtb.rs"]
mod dtb;
#[path = "../../tests/common/kallsyms.rs"]
#[allow(dead_code)]
mod kallsyms;
#[path = "../../tests/common/ksymtab.rs"]
#[allow(clippy::too_many_lines)]
mod ksymtab;
#[path = "../../tests/common/uki.rs"]
mod uki;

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

/// The `boot` member of the JSON report and the matching `--text` lines.
fn boot(name: &str, image: &[u8], json: [&str; 4], text: &[&str]) {
    let f = scratch(name, image);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    let v = |s: &str| {
        if s.is_empty() {
            "null".to_string()
        } else {
            format!("\"{s}\"")
        }
    };
    let want = format!(
        "\"boot\":{{\"load_address\":{},\"load_offset\":{},\"entry\":{},\"entry_offset\":{}}}",
        v(json[0]),
        v(json[1]),
        v(json[2]),
        v(json[3])
    );
    assert!(out.contains(&want), "{name}: missing {want} in {out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    let lines: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| {
            [
                "load address:",
                "load offset:",
                "entry point:",
                "entry offset:",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .collect();
    assert_eq!(lines, text, "{name}: {out}");
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// A setup header of `protocol`: `loadflags` at 0x211, `code32_start` at 0x214, `xloadflags` at 0x236.
fn x86(protocol: u16, loadflags: u8, code32_start: u32, xloadflags: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x800];
    put(&mut b, 0x1fe, &0xaa55u16.to_le_bytes());
    put(&mut b, 0x202, b"HdrS");
    put(&mut b, 0x206, &protocol.to_le_bytes());
    b[0x211] = loadflags;
    put(&mut b, 0x214, &code32_start.to_le_bytes());
    put(&mut b, 0x236, &xloadflags.to_le_bytes());
    b
}

/// A PE image with no sections and the entry point at `rva`, the PE header at 0x40.
fn pe(machine: u16, rva: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    put(&mut b, 0, b"MZ");
    b[0x3c] = 0x40;
    put(&mut b, 0x40, b"PE\0\0");
    put(&mut b, 0x44, &machine.to_le_bytes());
    put(&mut b, 0x54, &0x70u16.to_le_bytes()); // SizeOfOptionalHeader
    put(&mut b, 0x58, &0x20bu16.to_le_bytes()); // PE32+
    put(&mut b, 0x68, &rva.to_le_bytes()); // AddressOfEntryPoint
    b
}

/// A FIT whose kernel node states `load` and `entry`, with `default` as the chosen configuration.
fn fit(default: &[u8]) -> Vec<u8> {
    use dtb::{node, prop, pstr, pu32};
    let tree = node(
        "",
        vec![
            node(
                "images",
                vec![
                    node("fdt-1", vec![pu32("load", 1)]),
                    node(
                        "kernel-1",
                        vec![
                            pstr("type", "kernel"),
                            pu32("load", 0x8008_0000),
                            pu32("entry", 0x8008_0040),
                        ],
                    ),
                ],
            ),
            node(
                "configurations",
                vec![
                    prop("default", default),
                    node("conf-1", vec![pstr("kernel", "kernel-1")]),
                ],
            ),
        ],
    );
    dtb::build(&tree, &dtb::Opts::default())
}

#[test]
fn cli_boot_x86() {
    boot(
        "boot-x64",
        &x86(0x20f, 1, 0x10_0000, 1),
        ["0x100000", "", "0x100000", "0x200"],
        &[
            "load address: 0x100000",
            "entry point: 0x100000",
            "entry offset: 0x200",
        ],
    );
    // Loaded low, a `code32_start` a loader changed, and no 64-bit entry.
    boot(
        "boot-x86-low",
        &x86(0x20f, 0, 0x1234, 0),
        ["0x10000", "", "0x1234", ""],
        &["load address: 0x10000", "entry point: 0x1234"],
    );
    // Before protocol 2.12 the word at 0x236 is not `xloadflags`.
    boot(
        "boot-x86-old",
        &x86(0x20b, 1, 0x10_0000, 1),
        ["0x100000", "", "0x100000", ""],
        &["load address: 0x100000", "entry point: 0x100000"],
    );
}

#[test]
fn cli_boot_flat_images() {
    let mut a = arm64();
    put(&mut a, 8, &0x20_0000u64.to_le_bytes());
    boot(
        "boot-arm64",
        &a,
        ["", "0x200000", "", "0x0"],
        &["load offset: 0x200000", "entry offset: 0x0"],
    );
    // `image_size` 0: a kernel before v3.17, whose offset is taken to be 0x80000.
    put(&mut a, 0x10, &0u64.to_le_bytes());
    boot(
        "boot-arm64-old",
        &a,
        ["", "0x80000", "", "0x0"],
        &["load offset: 0x80000", "entry offset: 0x0"],
    );

    let mut r = vec![0u8; 64];
    put(&mut r, 8, &0x40_0000u64.to_le_bytes());
    put(&mut r, 0x38, b"RSC\x05");
    // No `image_size`: U-Boot's `booti` refuses the image, so no entry rule applies.
    boot(
        "boot-riscv-nosize",
        &r,
        ["", "0x400000", "", ""],
        &["load offset: 0x400000"],
    );
    put(&mut r, 0x10, &0x1000u64.to_le_bytes());
    boot(
        "boot-riscv",
        &r,
        ["", "0x400000", "", "0x0"],
        &["load offset: 0x400000", "entry offset: 0x0"],
    );
    // Only the deprecated magic: `booti` checks `magic2`.
    put(&mut r, 0x30, b"RISCV\0\0\0");
    put(&mut r, 0x38, &[0; 4]);
    boot(
        "boot-riscv-old",
        &r,
        ["", "0x400000", "", ""],
        &["load offset: 0x400000"],
    );

    let mut z = vec![0u8; 0x100];
    put(&mut z, 0x24, &0x016f_2818u32.to_le_bytes());
    boot(
        "boot-zimage",
        &z,
        ["", "", "", "0x0"],
        &["entry offset: 0x0"],
    );
    put(&mut z, 0x28, &0x8000u32.to_le_bytes());
    boot(
        "boot-zimage-rom",
        &z,
        ["0x8000", "", "", "0x0"],
        &["load address: 0x8000", "entry offset: 0x0"],
    );

    let mut u = vec![0u8; 64];
    put(&mut u, 0, &0x2705_1956u32.to_be_bytes());
    put(&mut u, 16, &0x8000_8000u32.to_be_bytes());
    put(&mut u, 20, &0x8000_8040u32.to_be_bytes());
    boot(
        "boot-uimage",
        &u,
        ["0x80008000", "", "0x80008040", ""],
        &["load address: 0x80008000", "entry point: 0x80008040"],
    );
}

#[test]
fn cli_boot_containers() {
    boot(
        "boot-fit",
        &fit(b"conf-1\0"),
        ["0x80080000", "", "0x80080040", ""],
        &["load address: 0x80080000", "entry point: 0x80080040"],
    );
    boot("boot-fit-none", &fit(b"conf-2\0"), ["", "", "", ""], &[]);
    // A `default` that is not a string is reported, not passed over.
    let f = scratch("boot-fit-bad", &fit(b"x"));
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("\"boot_issue\":\""), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("warning: boot: "), "{out}");

    let mut e = vec![0u8; 64];
    put(&mut e, 0, b"\x7fELF\x02\x01");
    boot("boot-elf-none", &e, ["", "", "", ""], &[]);
    put(&mut e, 24, &0x100_0000u64.to_le_bytes());
    boot(
        "boot-elf",
        &e,
        ["", "", "0x1000000", ""],
        &["entry point: 0x1000000"],
    );

    boot(
        "boot-pe",
        &pe(0x8664, 0x1230),
        ["", "", "", "0x1230"],
        &["entry offset: 0x1230"],
    );
    boot("boot-pe-none", &pe(0x8664, 0), ["", "", "", ""], &[]);

    // `ImageBase` (PE32+, offset 24 of the optional header at 0x58) is a preference while the image can be
    // relocated, and the load address once `IMAGE_FILE_RELOCS_STRIPPED` (Characteristics, 0x56) is set.
    let mut based = pe(0x8664, 0x1230);
    put(&mut based, 0x70, &0x1_4000_0000u64.to_le_bytes());
    boot(
        "boot-pe-preferred",
        &based,
        ["", "", "", "0x1230"],
        &["entry offset: 0x1230"],
    );
    based[0x56] = 1;
    boot(
        "boot-pe-fixed",
        &based,
        ["0x140000000", "", "0x140001230", "0x1230"],
        &[
            "load address: 0x140000000",
            "entry point: 0x140001230",
            "entry offset: 0x1230",
        ],
    );
    put(&mut based, 0x70, &0u64.to_le_bytes());
    boot(
        "boot-pe-fixed-zero",
        &based,
        ["", "", "", "0x1230"],
        &["entry offset: 0x1230"],
    );

    let mut z = pe(0xaa64, 0x2000);
    put(&mut z, 0, b"MZ\0\0zimg");
    put(&mut z, 8, &0x100u32.to_le_bytes());
    put(&mut z, 12, &8u32.to_le_bytes());
    put(&mut z, 0x18, b"gzip");
    boot(
        "boot-zboot",
        &z,
        ["", "", "", "0x2000"],
        &["entry offset: 0x2000"],
    );

    // The LoongArch header: entry at 8, load offset at 0x18, `LINUX_PE_MAGIC` at 0x38.
    let mut l = pe(0x6264, 0x3000);
    put(&mut l, 8, &0x90_0000u64.to_le_bytes());
    put(&mut l, 0x18, &0x20_0000u64.to_le_bytes());
    put(&mut l, 0x38, &0x8182_23cdu32.to_le_bytes());
    boot(
        "boot-loongarch",
        &l,
        ["", "0x200000", "0x900000", ""],
        &["load offset: 0x200000", "entry point: 0x900000"],
    );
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

/// The `--recover` JSON of an image, and the exit status.
fn recover(name: &str, image: &[u8], extra: &[&str]) -> (String, Option<i32>) {
    let f = scratch(name, image);
    let mut args = vec!["--recover"];
    args.extend_from_slice(extra);
    args.push(f.to_str().unwrap());
    let o = run(&args);
    (String::from_utf8(o.stdout).unwrap(), o.status.code())
}

/// A `kallsyms` image of the v7.0 layout (an ELF file) holding `syms`.
fn kallsyms_image(syms: &[kallsyms::Sym]) -> Vec<u8> {
    kallsyms::build(&kallsyms::Spec::v7(), syms).image
}

fn kallsyms_syms() -> Vec<kallsyms::Sym> {
    kallsyms::symbols_for(&kallsyms::Spec::v7())
}

fn exports_image(
    names: ksymtab::Names,
    split: ksymtab::Split,
    crcs: ksymtab::Crcs,
) -> ksymtab::Image {
    ksymtab::build(ksymtab::Opts {
        crcs,
        split,
        names,
        ..ksymtab::Opts::default()
    })
}

/// The elements of the `"list"` of exports, as the emitter's symbols say they must be.
fn export_list(syms: &[ksymtab::Sym], value: impl Fn(u64) -> u64) -> String {
    let items: Vec<String> = syms
        .iter()
        .map(|s| {
            let ns = s
                .ns
                .as_ref()
                .map_or_else(|| "null".to_string(), |n| format!("\"{n}\""));
            format!(
                "{{\"name\":\"{}\",\"value\":\"{:#x}\",\"namespace\":{ns},\"crc\":\"{:#010x}\",\"gpl_only\":{}}}",
                s.name,
                value(s.value),
                s.crc,
                s.gpl
            )
        })
        .collect();
    format!("\"list\":[{}]", items.join(","))
}

/// An arm64 `Image` header in front of `body`.
fn arm64_with(body: &[u8]) -> Vec<u8> {
    let mut b = arm64();
    b.extend_from_slice(body);
    let memory = b.len() as u64 + ksymtab::BSS;
    b[0x10..0x18].copy_from_slice(&memory.to_le_bytes());
    b
}

/// An image with a banner, the two copies of `init_uts_ns` a kernel links, and an embedded configuration.
fn metadata_image(uts_release: &str) -> Vec<u8> {
    let uts = |version: &str| {
        let mut b = vec![0u8; 6 * 65];
        for (i, f) in ["Linux", "(none)", uts_release, version, "aarch64", "(none)"]
            .iter()
            .enumerate()
        {
            b[65 * i..65 * i + f.len()].copy_from_slice(f.as_bytes());
        }
        b
    };
    let version = "#5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024";
    let mut body =
        format!("Linux version 6.1.0-t (b@h) (gcc 12, ld 2.40) {version}\n\0").into_bytes();
    body.extend(uts("# SMP PREEMPT "));
    body.extend(uts(version));
    // A gzip member by shape only (RFC 1952): a header, two bytes, a CRC and the length 7.
    body.extend_from_slice(b"IKCFG_ST");
    body.extend_from_slice(&[
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3, 3, 0, 1, 2, 3, 4, 7, 0, 0, 0,
    ]);
    body.extend_from_slice(b"IKCFG_ED");
    arm64_with(&body)
}

#[test]
#[allow(clippy::too_many_lines)] // one row, several images
fn cli_recovery_report() {
    // Without the option there is no search and no member for one.
    let syms = kallsyms_syms();
    let image = kallsyms_image(&syms);
    let f = scratch("plain.elf", &image);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(!out.contains("\"recovery\""), "{out}");

    // The summary has the count and the base, and no symbol, whatever the table holds.
    let (out, code) = recover("sum.elf", &image, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(out.lines().count(), 1);
    assert!(out.ends_with("}}\n"), "{out}");
    let want = format!(
        "\"recovery\":{{\"kallsyms\":{{\"found\":true,\"method\":\"heuristic\",\"symbols\":{},\"text_address\":\"0xffffffff81000000\"",
        syms.len()
    );
    assert!(out.contains(&want), "{out}");
    assert!(out.len() < 4000 && !out.contains("\"list\""), "{out}");
    assert!(!out.contains("some_data_19"), "{out}");

    // Every symbol, in table order, only on request.
    let (out, _) = recover("all.elf", &image, &["--symbols"]);
    let items: Vec<String> = syms
        .iter()
        .map(|s| {
            format!(
                "{{\"address\":\"{:#x}\",\"type\":\"{}\",\"name\":\"{}\"}}",
                s.addr,
                char::from(s.kind),
                s.name
            )
        })
        .collect();
    assert!(
        out.contains(&format!("\"list\":[{}]}},\"ksymtab\"", items.join(","))),
        "{out}"
    );
    let f = scratch("all2.elf", &image);
    let out = String::from_utf8(run(&["--text", "--symbols", f.to_str().unwrap()]).stdout).unwrap();
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("    ffffffff"))
        .collect();
    assert_eq!(lines.len(), syms.len());
    for (line, s) in lines.iter().zip(&syms) {
        assert_eq!(
            *line,
            format!("    {:016x} {} {}", s.addr, char::from(s.kind), s.name)
        );
    }

    // Exports by section name: the tables, and every export with its CRC, namespace and licence flag.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("x.elf", &img.bytes, &[]);
    let want = format!(
        "\"exports\":{},\"layout\":\"prel32-namespace\",\"entry_size\":12",
        img.syms.len()
    );
    assert!(out.contains(&want), "{out}");
    assert!(
        out.contains(&format!("\"count\":{},\"gpl_only\":false", img.first)),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "\"count\":{},\"gpl_only\":true",
            img.syms.len() - img.first
        )),
        "{out}"
    );
    assert!(!out.contains("\"list\""), "{out}");
    let (out, _) = recover("x2.elf", &img.bytes, &["--exports"]);
    assert!(out.contains(&export_list(&img.syms, |v| v)), "{out}");
    let f = scratch("x3.elf", &img.bytes);
    let out = String::from_utf8(run(&["--text", "--exports", f.to_str().unwrap()]).stdout).unwrap();
    for s in &img.syms {
        let ns = s.ns.as_ref().map_or(String::new(), |n| format!(" [{n}]"));
        let gpl = if s.gpl { " gpl" } else { "" };
        let want = format!(
            "    {:#x} {}{ns} crc {:#010x}{gpl}\n",
            s.value, s.name, s.crc
        );
        assert!(out.contains(&want), "missing {want} in {out}");
    }

    // A raw image: no section headers, place-relative entries, values relative to the start of the file, and
    // one export in the memory past the file that only the header's image size covers.
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::Literal,
    );
    let raw = arm64_with(&img.bytes[ksymtab::SEG..]);
    let (out, _) = recover("raw.img", &raw, &["--exports"]);
    assert!(
        out.contains(&export_list(&img.syms, |v| v - ksymtab::BASE64 + 64)),
        "{out}"
    );

    // A compressed kernel says why nothing was found.
    let mut bz = vec![0u8; 0x2000];
    bz[0x1f1] = 4;
    bz[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    bz[0x202..0x206].copy_from_slice(b"HdrS");
    bz[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    let (out, code) = recover("bz.img", &bz, &[]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("\"kallsyms\":{\"found\":false,\"method\":\"heuristic\",\"reason\":\"no kallsyms token table was found\",\"note\":\"the kernel in this file is compressed\"}"),
        "{out}"
    );

    // Noise: nothing is found, and nothing is invented.
    let (out, code) = recover("noise.bin", b"not a kernel", &["--symbols", "--exports"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("\"kallsyms\":{\"found\":false,\"method\":\"heuristic\",\"reason\":\"no kallsyms token table was found\"},\"ksymtab\":{\"found\":false,\"reason\":\"not searched: the image does not say its word size and byte order\"},\"uts\":null"),
        "{out}"
    );
    assert!(out.contains("\"version_agreement\":null}"), "{out}");
    assert!(!out.contains("\"list\""), "{out}");

    // The uts name, the configuration's range and the version agreement.
    let image = metadata_image("6.1.0-t");
    let (out, _) = recover("meta.img", &image, &[]);
    let start = image.windows(8).position(|w| w == b"IKCFG_ST").unwrap() + 8;
    for want in [
        "\"release\":\"6.1.0-t\",\"version\":\"#5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024\",\"machine\":\"aarch64\"".to_string(),
        "\"copies\":2,\"build_number\":true".to_string(),
        format!("\"ikconfig\":{{\"found\":true,\"method\":\"heuristic\",\"offset\":{start},\"length\":20,\"text_size\":7"),
        "\"version_agreement\":{\"banner_uts\":\"agree\"}".to_string(),
        "\"banner\":{\"method\":\"heuristic\"".to_string(),
        "\"evidence\":{\"checks\":[\"linux-version-prefix\",\"printable-line\",\"dotted-release\",\"documented-shape\"]}".to_string(),
        "\"checks\":[\"six-nul-padded-fields\",\"sysname-linux\",\"domainname-none\"]".to_string(),
        "\"checks\":[\"ikcfg-start\",\"gzip-header\",\"ikcfg-end\"]".to_string(),
    ] {
        assert!(out.contains(&want), "missing {want} in {out}");
    }
    let (out, _) = recover("meta2.img", &metadata_image("6.1.1-t"), &[]);
    assert!(out.contains("\"banner_uts\":\"disagree\""), "{out}");
    let f = scratch("meta3.img", &image);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "uts (heuristic): Linux 6.1.0-t #5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024 aarch64 (2 copies)",
        &format!("ikconfig (heuristic): gzip at {start:#x}, 20 bytes, 7 inflated"),
        "version agreement: banner_uts agree",
        "    checks: six-nul-padded-fields, sysname-linux, domainname-none\n",
        "    checks: ikcfg-start, gzip-header, ikcfg-end\n",
        "kallsyms: not found (searched)",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

/// Names come from the image. The search accepts only printable ASCII in a token table, so what is left to escape
/// is the quote and the backslash. The longest name a kernel table can hold (`KSYM_NAME_LEN` less the type
/// letter) is written whole.
#[test]
fn cli_recovery_hostile_names() {
    let mut syms = kallsyms_syms();
    syms[5].name = "a\"b\\c".to_string();
    syms[6].name = "x".repeat(511);
    let f = scratch("names.elf", &kallsyms_image(&syms));
    let path = f.to_str().unwrap();
    let text = String::from_utf8(run(&["--text", "--symbols", path]).stdout).unwrap();
    assert!(text.contains(r#" a"b\\c"#), "{text}");
    assert!(text.contains(&format!(" {}\n", "x".repeat(511))), "{text}");
    let json = String::from_utf8(run(&["--symbols", path]).stdout).unwrap();
    assert!(json.contains(r#""name":"a\"b\\c""#), "{json}");
    assert!(
        json.contains(&format!("\"name\":\"{}\"}}", "x".repeat(511))),
        "{json}"
    );
}

/// Truncated and damaged images end with a status, never a crash.
#[test]
fn cli_recovery_damaged() {
    let syms = kallsyms_syms();
    let exports = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    for (name, image) in [
        ("k", kallsyms_image(&syms)),
        ("x", exports.bytes),
        ("m", metadata_image("6.1.0-t")),
    ] {
        for i in 1..8 {
            let cut = image.len() * i / 8;
            let mut flipped = image.clone();
            for at in (i * 13..flipped.len()).step_by(211) {
                flipped[at] ^= 0x80 >> (i % 8);
            }
            for (kind, bytes) in [("cut", &image[..cut]), ("flip", &flipped[..])] {
                let (_, code) = recover(
                    &format!("{name}-{kind}-{i}"),
                    bytes,
                    &["--symbols", "--exports"],
                );
                assert!(matches!(code, Some(0 | 1)), "{name} {kind} {i}: {code:?}");
            }
        }
    }
}

#[test]
fn cli_heuristic_flag() {
    // By section name: documented fields, so `header`, with what was checked.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("f1.elf", &img.bytes, &[]);
    for want in [
        "\"ksymtab\":{\"found\":true,\"method\":\"header\"",
        "\"evidence\":{\"found_by\":\"sections\",\"checks\":[\"whole-entries\",\"entries-resolve\",\"names-sorted\"]}",
        "\"kcrctab\":{\"state\":\"found\",\"method\":\"header\",\"evidence\":{\"checks\":[\"crc-section-holds-one-word-per-entry\"]}}",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }

    // The same tables with no section headers: a search, so `heuristic`.
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("f2.elf", &img.bytes, &[]);
    for want in [
        "\"ksymtab\":{\"found\":true,\"method\":\"heuristic\"",
        "\"evidence\":{\"found_by\":\"search\",\"checks\":[\"entries-resolve\",\"names-sorted\",\"run-of-at-least-8\",\"names-in-exported-string-block\"],\"stray_entries\":0}",
        "\"kcrctab\":{\"state\":\"found\",\"method\":\"heuristic\",\"evidence\":{\"checks\":[\"array-fits-between-entries-and-strings\"",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::None,
    );
    let (out, _) = recover("f3.elf", &img.bytes, &[]);
    assert!(
        out.contains("\"kcrctab\":{\"state\":\"absent\",\"method\":\"heuristic\""),
        "{out}"
    );

    // A damaged value leaves part of the table, and both views say that there is more.
    let mut bytes = img.bytes.clone();
    let at = img.ksymtab + 20 * img.entry_size;
    bytes[at..at + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    let (out, _) = recover("f3b.elf", &bytes, &[]);
    assert!(out.contains("\"exports\":20,"), "{out}");
    assert!(out.contains("\"stray_entries\":20}"), "{out}");
    let f = scratch("f3c.elf", &bytes);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains("warning: 20 more entries look like exports"),
        "{out}"
    );

    // kallsyms is always a search. A name index that does not agree is said, and is not listed as a check.
    let spec = kallsyms::Spec::v7();
    let built = kallsyms::build(&spec, &kallsyms_syms());
    let (out, _) = recover("f4.elf", &built.image, &[]);
    for want in [
        "\"kallsyms\":{\"found\":true,\"method\":\"heuristic\"",
        "\"name_index\":\"verified\"",
        "\"address_mapping\":\"elf-segments\"",
        "\"checks\":[\"token-index-strictly-rising\",\"token-table-matches-index\",\"markers-and-count-agree\",\"addresses-never-decrease\",\"name-index-in-name-order\"]",
        "\"offsets\":{\"num_syms\":",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    // Every table that was found says how.
    assert_eq!(
        out.matches("\"found\":true").count(),
        out.matches("\"found\":true,\"method\":").count()
    );
    let mut image = built.image.clone();
    let seqs = built.seqs.expect("a name index");
    image[seqs..seqs + 6].rotate_left(3);
    let (out, _) = recover("f5.elf", &image, &[]);
    assert!(out.contains("\"name_index\":\"mismatch\""), "{out}");
    assert!(!out.contains("name-index-in-name-order"), "{out}");

    // The text view says the same.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let f = scratch("f6.elf", &img.bytes);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "ksymtab (header): ",
        "kcrctab (header): found; checks: crc-section",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    let f = scratch("f7.elf", &built.image);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "kallsyms (heuristic): ",
        "checks: token-index-strictly-rising, ",
        "name index verified",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

/// A real `vmlinux` of the build that wrote `System.map`: every listed symbol is a line of the map (the address,
/// type and name), and every listed export has the map's value for its name. Without `CONFIG_KALLSYMS` the map is
/// only used for the exports.
#[test]
#[ignore = "needs a real vmlinux and its map: set VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
fn cli_recovery_real() {
    let image = std::env::var("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX");
    let map = std::env::var("VMLINUXKIT_REAL_SYSTEM_MAP").expect("VMLINUXKIT_REAL_SYSTEM_MAP");
    let map = std::fs::read_to_string(map).unwrap();
    let lines: std::collections::HashSet<&str> = map.lines().collect();
    let o = run(&["--text", "--symbols", "--exports", &image]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    let (kallsyms, exports) = out.split_once("\n  ksymtab (").expect("an export table");
    let symbols = kallsyms
        .lines()
        .filter(|l| l.strip_prefix("    ").is_some_and(|l| lines.contains(l)))
        .count();
    if let Some((_, rest)) = kallsyms.split_once("  kallsyms (heuristic): ") {
        let count: usize = rest.split(' ').next().unwrap().parse().unwrap();
        assert_eq!(symbols, count, "symbols that are lines of the map");
    }
    let values: std::collections::HashSet<(u64, &str)> = map
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let a = u64::from_str_radix(f.next()?, 16).ok()?;
            Some((a, f.nth(1)?))
        })
        .collect();
    let mut checked = 0;
    for line in exports.lines().filter(|l| l.starts_with("    0x")) {
        let mut f = line.split_whitespace();
        let value = u64::from_str_radix(&f.next().unwrap()[2..], 16).unwrap();
        let name = f.next().unwrap();
        if name != "entries" {
            assert!(values.contains(&(value, name)), "{line}");
            checked += 1;
        }
    }
    assert!(checked > 0, "no export listed");
    eprintln!("{symbols} symbols and {checked} exports agree with the map");
}

/// A raw kernel image (no ELF header, no boot header: a 32-bit ARM `arch/arm/boot/Image`, or an arm64 `Image`)
/// and the `System.map` of its build: the symbol count and the export count equal the map's. The 32-bit ARM
/// kernel stores absolute addresses, so its exports resolve only against the text address the symbol table
/// gives and a memory size that reaches `.bss` (`_end`).
#[test]
#[ignore = "needs VMLINUXKIT_REAL_RAW_IMAGE and VMLINUXKIT_REAL_RAW_MAP"]
fn cli_recovery_real_raw() {
    let image = std::env::var("VMLINUXKIT_REAL_RAW_IMAGE").expect("VMLINUXKIT_REAL_RAW_IMAGE");
    let map = std::env::var("VMLINUXKIT_REAL_RAW_MAP").expect("VMLINUXKIT_REAL_RAW_MAP");
    let map = std::fs::read_to_string(map).unwrap();
    let exports = map
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|n| n.strip_prefix("__ksymtab_").is_some_and(|r| !r.is_empty()))
        .count();
    let symbols = map
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            f.next()?;
            Some(f.next()?.as_bytes()[0])
        })
        .filter(|k| !matches!(k, b'u' | b'n' | b'A' | b'a'))
        .count();
    // Older kernels leave the labels of the kallsyms tables themselves out of kallsyms; `System.map` has them.
    let labels = map
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|n| {
            [
                "offsets",
                "relative_base",
                "num_syms",
                "names",
                "markers",
                "token_table",
                "token_index",
            ]
            .iter()
            .any(|t| n.strip_prefix("kallsyms_") == Some(t))
        })
        .count();
    let o = run(&["--text", "--recover", "--symbols", &image]);
    let out = String::from_utf8(o.stdout).unwrap();
    let symbols = if out.contains(" kallsyms_num_syms\n") {
        symbols
    } else {
        symbols - labels
    };
    assert!(
        out.contains(&format!("kallsyms (heuristic): {symbols} symbols")),
        "expected {symbols} symbols"
    );
    assert!(
        out.contains(&format!("ksymtab (heuristic): {exports} exports")),
        "{out}"
    );
}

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
        r#""release":"6.1.0-t","user":"b","host":"h","compiler":"gcc 12","linker":"ld 2.40","build_number":5,"smp":true,"preempt":"dynamic","complete":true,"timestamp":"Mon Jan  1 00:00:00 UTC 2024","evidence":{"checks":["linux-version-prefix","printable-line","dotted-release","documented-shape"]}}"#,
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
    b[0x1f2..0x1f4].copy_from_slice(&1u16.to_le_bytes()); // root_flags
    b[0x1fa..0x1fc].copy_from_slice(&0xffffu16.to_le_bytes()); // vid_mode
    b[0x236..0x238].copy_from_slice(&0x0009u16.to_le_bytes()); // kernel_64 and efi_handover_64
    b[0x264..0x268].copy_from_slice(&0x1000u32.to_le_bytes());
    b[0x1fc..0x1fe].copy_from_slice(&0x0802u16.to_le_bytes()); // root_dev
    b[0x200..0x202].copy_from_slice(&[0xeb, 0x6a]); // jump
    b[0x26c..0x274].copy_from_slice(&[0x8c, 0xd8, 0x8e, 0xc0, 0xfc, 0x8c, 0xd2, 0x39]); // where it goes
    b[0x208..0x20c].copy_from_slice(&0x9000_0012u32.to_le_bytes()); // realmode_swtch
    b[0x20c..0x20e].copy_from_slice(&0x1000u16.to_le_bytes()); // start_sys_seg
    b[0x22c..0x230].copy_from_slice(&0x7fff_ffffu32.to_le_bytes()); // initrd_addr_max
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
    assert!(out.contains(r#""root_flags":1,"vid_mode":65535"#), "{out}");
    let want = r#""jump":"eb6a","jump_code":"8cd88ec0fc8cd239","header_end":"0x26c","root_dev":2050,"realmode_swtch":"0x90000012","start_sys_seg":"0x1000","initrd_addr_max":"0x7fffffff""#;
    assert!(out.contains(want), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains("root default: read-only (root_flags 0x1)"),
        "{out}"
    );
    assert!(out.contains("video mode: 0xffff (normal)"), "{out}");
    for want in [
        "root device: 0x0802",
        "jump: eb 6a (header ends at 0x26c)",
        "code at the header end: 8cd88ec0fc8cd239",
        "real-mode switch hook: 0x90000012",
        "load-low segment: 0x1000",
        "highest initrd address: 0x7fffffff",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    assert!(
        out.contains("boot loader: GRUB (id 0x7, version 0x0)"),
        "{out}"
    );
    assert!(out.contains("EFI handover 64-bit entry: +0x1200"), "{out}");

    // The same image at rest, as a build leaves it: no loader wrote the header, so none is named.
    b[0x210] = 0;
    b[0x1f2] = 0;
    b[0x1fa..0x1fc].copy_from_slice(&0x0317u16.to_le_bytes());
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
    assert!(
        out.contains("root default: read-write (root_flags 0x0)"),
        "{out}"
    );
    assert!(out.contains("video mode: 0x0317\n"), "{out}");
    assert!(!out.contains("LILO"), "{out}");
}

#[test]
fn cli_size_trailer() {
    // Protocol 2.15, four setup sectors, a payload 16 bytes into the protected-mode code: an LZ4 legacy stream and
    // the four bytes the build appends, 0x0012_3456.
    let mut b = vec![0u8; 0x1000];
    b[0x1f1] = 4;
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    b[0x248..0x24c].copy_from_slice(&16u32.to_le_bytes());
    b[0x24c..0x250].copy_from_slice(&12u32.to_le_bytes());
    b[0xa10..0xa1c].copy_from_slice(b"\x02\x21\x4c\x18abcd\x56\x34\x12\0");
    let f = scratch("trailer.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""payload":{"offset":2576,"length":8,"format":"lz4","size_trailer":1193046}"#
        ),
        "{out}"
    );
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "payload: Lz4, bytes 2576..2584",
        "uncompressed size the build appended: 1193046",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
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

/// The salt note's descriptor is as long as the image says; what is printed of it is not.
#[test]
fn cli_build_salt_is_cut() {
    let salt = vec![1u8; 100_000];
    let at = 64 + 56;
    let mut b = vec![0u8; at];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 2;
    b[18] = 62;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    for w in [6, salt.len() as u32, 0x100] {
        b.extend_from_slice(&w.to_le_bytes());
    }
    b.extend_from_slice(b"Linux\0\0\0");
    b.extend_from_slice(&salt);
    b[64] = 4;
    b[64 + 8..64 + 16].copy_from_slice(&(at as u64).to_le_bytes());
    let len = (b.len() - at) as u64;
    b[64 + 32..64 + 40].copy_from_slice(&len.to_le_bytes());
    let f = scratch("salt.elf", &b);
    for (flag, one) in [("--json", "\\u0001"), ("--text", "\\x01")] {
        let o = run(&[flag, f.to_str().unwrap()]);
        let out = String::from_utf8(o.stdout).unwrap();
        // The first 256 bytes of the salt, and no more.
        assert!(out.contains(&one.repeat(256)), "{flag}");
        assert!(!out.contains(&one.repeat(257)), "{flag}");
        assert!(out.len() < 8_000, "{flag}: {} bytes of output", out.len());
    }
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

/// A FIT with one image per placement of its bytes, and `extra` images after them; the two external payloads
/// follow the tree. Returns the file and where `INLINE!`, `STORED!!` and `PLACED` landed in it.
fn fit_listing(extra: Vec<dtb::Item>) -> (Vec<u8>, [usize; 3]) {
    use dtb::{node, prop, pstr, pu32};
    let tree = |position: u32, extra: Vec<dtb::Item>| {
        let mut images = vec![
            node(
                "kernel-1",
                vec![
                    pstr("type", "kernel"),
                    pstr("os", "linux"),
                    pstr("arch", "arm64"),
                    pstr("compression", "gzip"),
                    pu32("load", 0x8008_0000),
                    pu32("entry", 0x8008_0040),
                    prop("data", b"INLINE!"),
                ],
            ),
            node(
                "ramdisk-1",
                vec![
                    pstr("type", "ramdisk"),
                    pu32("data-offset", 0),
                    pu32("data-size", 8),
                ],
            ),
            node(
                "fdt-1",
                vec![pu32("data-position", position), pu32("data-size", 6)],
            ),
            node("none-1", vec![]),
            node(
                "far-1",
                vec![pu32("data-position", 0xffff_0000), pu32("data-size", 4)],
            ),
            node("bad-1", vec![prop("type", b"x")]),
        ];
        images.extend(extra);
        node(
            "",
            vec![
                node("images", images),
                node("configurations", vec![pstr("default", "conf-1")]),
            ],
        )
    };
    let n = extra.len();
    let copy = |v: &[dtb::Item]| -> Vec<dtb::Item> { v.iter().map(clone_item).collect() };
    let bare = dtb::build(&tree(0, copy(&extra)), &dtb::Opts::default()).len();
    let store_at = bare.next_multiple_of(4);
    let mut store = vec![0u8; store_at - bare];
    store.extend_from_slice(b"STORED!!PLACED");
    let opts = dtb::Opts {
        store,
        ..dtb::Opts::default()
    };
    let position = u32::try_from(store_at + 8).unwrap();
    let file = dtb::build(&tree(position, extra), &opts);
    assert!(n == 0 || file.len() > bare);
    let at = |s: &[u8]| file.windows(s.len()).position(|w| w == s).unwrap();
    let offsets = [at(b"INLINE!"), at(b"STORED!!"), at(b"PLACED")];
    (file, offsets)
}

fn clone_item(i: &dtb::Item) -> dtb::Item {
    match i {
        dtb::Item::Prop(n, v) => dtb::Item::Prop(n.clone(), v.clone()),
        dtb::Item::Node(n, c) => dtb::Item::Node(n.clone(), c.iter().map(clone_item).collect()),
    }
}

fn outputs(name: &str, image: &[u8]) -> (String, String) {
    let f = scratch(name, image);
    let json = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    let text = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    (json, text)
}

#[test]
fn cli_fit_listing() {
    let (file, [inline, stored, placed]) = fit_listing(Vec::new());
    let (json, text) = outputs("list.itb", &file);
    for want in [
        "\"fit\":{\"default\":\"conf-1\",\"images\":[".to_string(),
        format!(
            "{{\"name\":\"kernel-1\",\"type\":\"kernel\",\"os\":\"linux\",\"arch\":\"arm64\",\"compression\":\"gzip\",\"load\":\"0x80080000\",\"entry\":\"0x80080040\",\"placement\":\"data\",\"offset\":{inline},\"size\":7}}"
        ),
        format!(
            "{{\"name\":\"ramdisk-1\",\"type\":\"ramdisk\",\"os\":null,\"arch\":null,\"compression\":null,\"load\":null,\"entry\":null,\"placement\":\"data-offset\",\"offset\":{stored},\"size\":8}}"
        ),
        format!("\"placement\":\"data-position\",\"offset\":{placed},\"size\":6}}"),
        "\"placement\":\"none\",\"offset\":null,\"size\":null,\"data_issue\":\"".to_string(),
        "\"name\":\"far-1\"".to_string(),
        "\"placement\":\"data-position\",\"offset\":null,\"size\":null,\"data_issue\":\""
            .to_string(),
        "},{\"issue\":\"".to_string(),
        "\"images_truncated\":false}".to_string(),
    ] {
        assert!(json.contains(&want), "missing {want} in {json}");
    }
    for want in [
        "  FIT default configuration: conf-1\n".to_string(),
        format!(
            "  FIT image kernel-1: kernel linux arm64 gzip, load 0x80080000, entry 0x80080040, 7 bytes at {inline:#x} (data)\n"
        ),
        format!("  FIT image ramdisk-1: ramdisk, 8 bytes at {stored:#x} (data-offset)\n"),
        format!("  FIT image fdt-1:, 6 bytes at {placed:#x} (data-position)\n"),
        "  FIT image none-1:, data (none): ".to_string(),
        "  warning: FIT image: ".to_string(),
    ] {
        assert!(text.contains(&want), "missing {want} in {text}");
    }
    assert!(!text.contains("only the first"), "{text}");

    // A `default` that is not a string is said.
    let (json, text) = outputs("list-bad.itb", &fit(b"x"));
    assert!(
        json.contains("\"fit\":{\"default\":null,\"default_issue\":\""),
        "{json}"
    );
    assert!(
        text.contains("warning: FIT default configuration: "),
        "{text}"
    );

    // Other images have neither member.
    let (json, text) = outputs("list-arm64", &arm64());
    assert!(
        !json.contains("\"fit\"") && !json.contains("\"uki\""),
        "{json}"
    );
    assert!(!text.contains("FIT ") && !text.contains("UKI "), "{text}");
}

#[test]
fn cli_fit_listing_hostile() {
    use dtb::{node, pstr};
    let numbered =
        |n: usize| -> Vec<dtb::Item> { (0..n).map(|i| node(&format!("x-{i}"), vec![])).collect() };
    // Six images are there already: 128 in all is listed whole, one more is not.
    let (json, text) = outputs("cap-ok.itb", &fit_listing(numbered(122)).0);
    assert!(json.contains("\"name\":\"x-121\""), "{json}");
    assert!(json.contains("\"images_truncated\":false"), "{json}");
    assert!(!text.contains("only the first"), "{text}");
    let (json, text) = outputs("cap-over.itb", &fit_listing(numbered(2000)).0);
    assert!(json.contains("\"name\":\"x-121\""), "{json}");
    assert!(!json.contains("\"name\":\"x-122\""), "{json}");
    assert!(json.contains("\"images_truncated\":true"), "{json}");
    assert!(text.contains("only the first 128 images"), "{text}");
    assert!(!text.contains("x-122:"), "{text}");

    // Long and control-character strings are cut and escaped. The cut does not split a character.
    let long = format!("a{}", "\u{e9}".repeat(4000));
    let (json, text) = outputs(
        "cap-str.itb",
        &fit_listing(vec![node(
            "s-1",
            vec![pstr("os", &long), pstr("arch", "a\u{1b}[2Jb")],
        )])
        .0,
    );
    let kept = format!("a{}", "\u{e9}".repeat(63));
    assert!(json.contains(&format!("\"os\":\"{kept}\"")), "{json}");
    assert!(json.contains("\"strings_truncated\":true"), "{json}");
    assert!(
        text.contains(&format!(" {kept} (truncated) a\\x1b[2Jb")),
        "{text}"
    );
    assert!(!json.contains('\u{1b}') && !text.contains('\u{1b}'));
    assert!(json.len() < 40_000, "{}", json.len());
}

#[test]
fn cli_uki_listing() {
    let profile = uki::sec(".profile", b"ID=one\n");
    let secs = [
        uki::sec(".linux", &arm64()),
        uki::sec(".osrel", b"ID=t\n"),
        uki::sec("a\x1bb", b"abc"),
        profile,
        uki::sec(".profile", b"ID=two\n"),
    ];
    let built = uki::build(0xaa64, &secs);
    let (json, text) = outputs("list.efi", &built.bytes);
    assert!(json.contains("\"kind\":\"uki\""), "{json}");
    let o = &built.offsets;
    let want = format!(
        "\"uki\":{{\"profiles\":2,\"sections\":[{{\"name\":\".linux\",\"offset\":{},\"size\":64,\"virtual_size\":64}},{{\"name\":\".osrel\",\"offset\":{},\"size\":5,\"virtual_size\":5}},{{\"name\":\"a\\u001bb\",\"offset\":{},\"size\":3,\"virtual_size\":3}},",
        o[0], o[1], o[2]
    );
    assert!(json.contains(&want), "missing {want} in {json}");
    for want in [
        "  UKI profiles: 2\n".to_string(),
        format!(
            "  UKI section .linux: 64 bytes at {:#x}, virtual size 64\n",
            o[0]
        ),
        format!(
            "  UKI section a\\x1bb: 3 bytes at {:#x}, virtual size 3\n",
            o[2]
        ),
    ] {
        assert!(text.contains(&want), "missing {want} in {text}");
    }
    assert!(!text.contains('\u{1b}'));
}

/// A real UKI: every section `objdump -h` lists is listed here at the same file offset.
/// `VMLINUXKIT_REAL_UKI_OBJDUMP` is the saved output of `objdump -h` on the same file.
#[test]
#[ignore = "needs a real UKI: set VMLINUXKIT_REAL_UKI and VMLINUXKIT_REAL_UKI_OBJDUMP"]
fn cli_uki_listing_real() {
    let image = std::env::var("VMLINUXKIT_REAL_UKI").expect("VMLINUXKIT_REAL_UKI");
    let dump = std::env::var("VMLINUXKIT_REAL_UKI_OBJDUMP").expect("VMLINUXKIT_REAL_UKI_OBJDUMP");
    let dump = std::fs::read_to_string(dump).unwrap();
    let out = String::from_utf8(run(&[&image]).stdout).unwrap();
    let mut seen = 0;
    for line in dump.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 7 || !f[1].starts_with('.') {
            continue;
        }
        let size = u64::from_str_radix(f[2], 16).unwrap();
        let offset = u64::from_str_radix(f[5], 16).unwrap();
        // `objdump` gives the virtual size; the bytes read are no more than the raw size, which is not smaller
        // here.
        let want = format!(
            "{{\"name\":\"{}\",\"offset\":{offset},\"size\":{size},\"virtual_size\":{size}}}",
            f[1]
        );
        assert!(out.contains(&want), "missing {want} in {out}");
        seen += 1;
    }
    assert_eq!(seen, out.matches("\"virtual_size\":").count());
    assert!(seen > 3, "{seen}");
}

/// A raw 32-bit ARM `Image` linked at `base`: a `kallsyms` table without `_text`, as a kernel built without
/// `KALLSYMS_ALL` has it, `init_uts_ns`, and the export tables. `shift` moves every export's symbol away from
/// the value its table entry holds.
fn arm_image(base: u64, first: &str, machine: &str, shift: u64) -> (Vec<u8>, ksymtab::Image) {
    const TABLES: usize = 0x8000;
    let stext = 0xc030_0000u64;
    let mut exports = ksymtab::symbols(stext);
    for s in &mut exports {
        // A `.bss` object, past the file, in no symbol table.
        if s.name == "jiffies" {
            s.value = 0xc100_0000;
        }
    }
    let mut syms = vec![kallsyms::Sym {
        addr: stext,
        kind: b'T',
        name: first.into(),
    }];
    let mut listed: Vec<_> = exports.iter().filter(|s| s.name != "jiffies").collect();
    listed.sort_by_key(|s| s.value);
    syms.extend(listed.iter().map(|s| kallsyms::Sym {
        addr: s.value + shift,
        kind: b'T',
        name: s.name.clone(),
    }));
    syms.extend(
        kallsyms::symbols(300, stext + 0x10_0000, false)
            .into_iter()
            .filter(|s| !s.name.starts_with("_text") && !s.name.starts_with("_stext")),
    );
    let spec = kallsyms::Spec {
        encoding: kallsyms::Encoding::BaseRelative,
        pointer: 4,
        elf: false,
        base,
        ..kallsyms::Spec::v7()
    };
    let mut image = kallsyms::build(&spec, &syms).image;
    for (i, f) in ["Linux", "(none)", "6.12.0-t", "#1 SMP", machine, "(none)"]
        .iter()
        .enumerate()
    {
        let at = 0x7000 + 65 * i;
        assert!(i > 0 || image.len() <= at, "the tables reach the uts name");
        image.resize(image.len().max(at + 65), 0);
        image[at..at + f.len()].copy_from_slice(f.as_bytes());
    }
    assert!(image.len() <= TABLES);
    image.resize(TABLES, 0);
    let tables = ksymtab::build_at(
        ksymtab::Opts {
            bits: 32,
            shape: ksymtab::Shape::Abs3,
            split: ksymtab::Split::Two,
            machine: 40,
            ..ksymtab::Opts::default()
        },
        exports,
        0,
        base + TABLES as u64,
    );
    image.extend_from_slice(&tables.bytes[ksymtab::SEG..]);
    (image, tables)
}

/// Without `_text` the base of a 32-bit ARM image is one of the documented ones, chosen by the image's own
/// export tables and symbols; `_stext` is not it.
#[test]
fn cli_recovery_arm_base_without_text() {
    for base in [0xc020_8000u64, 0xc000_8000] {
        let (image, tables) = arm_image(base, "_stext", "arm", 0);
        let (out, _) = recover("arm.img", &image, &["--exports"]);
        assert!(
            out.contains(&format!("\"exports\":{}", tables.syms.len())),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "\"image_base\":\"{base:#x}\",\"image_base_from\":\"documented-arm-bases\",\"values_agreeing\":39,\"values_compared\":39"
            )),
            "{out}"
        );
        assert!(out.contains(&export_list(&tables.syms, |v| v)), "{out}");
        let f = scratch("arm.img", &image);
        let out = run(&["--text", "--recover", f.to_str().unwrap()]).stdout;
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(&format!(
                "image base {base:#x}: a documented ARM base, 39 of 39"
            )),
            "{out}"
        );
    }
    // Symbols that disagree with the export values, a base that is not documented, and a machine that is not
    // ARM select nothing.
    for (base, machine, shift) in [
        (0xc020_8000, "arm", 4),
        (0xc021_0000, "arm", 0),
        (0xc020_8000, "mips", 0),
    ] {
        let (image, _) = arm_image(base, "_stext", machine, shift);
        let (out, _) = recover("arm-no.img", &image, &[]);
        assert!(out.contains("\"ksymtab\":{\"found\":false"), "{out}");
    }
}
