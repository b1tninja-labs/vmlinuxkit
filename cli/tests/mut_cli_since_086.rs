//! Tests added after a mutation run (`cargo mutants --in-diff`) over the code changed since `086bbbc`: each pins an
//! output of the command-line tool a surviving mutant had left unchecked. They run the built binary.
#![allow(clippy::doc_markdown, clippy::cast_possible_truncation)]

// The devicetree emitter of the library's own tests, written from the format description.
#[path = "../../tests/common/dtb.rs"]
mod dtb;
#[path = "../../tests/common/kallsyms.rs"]
#[allow(dead_code)]
mod kallsyms;
#[path = "../../tests/common/ksymtab.rs"]
#[allow(clippy::too_many_lines)]
mod ksymtab;

use std::path::PathBuf;
use std::process::{Command, Output};

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmlinuxkit-cli-mut086-{}", std::process::id()));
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

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// The LoongArch header words mean something only in an image whose PE machine is LoongArch: an x86-64 EFI image
/// that happens to hold `LINUX_PE_MAGIC` at 0x38 is read as any PE, by its entry point.
#[test]
fn cli_boot_loongarch_words_need_a_loongarch_machine() {
    let mut b = vec![0u8; 0x200];
    put(&mut b, 0, b"MZ");
    put(&mut b, 8, &0x90_0000u64.to_le_bytes());
    put(&mut b, 0x18, &0x20_0000u64.to_le_bytes());
    put(&mut b, 0x38, &0x8182_23cdu32.to_le_bytes());
    b[0x3c] = 0x40;
    put(&mut b, 0x40, b"PE\0\0");
    put(&mut b, 0x44, &0x8664u16.to_le_bytes());
    put(&mut b, 0x54, &0x70u16.to_le_bytes()); // SizeOfOptionalHeader
    put(&mut b, 0x58, &0x20bu16.to_le_bytes()); // PE32+
    put(&mut b, 0x68, &0x3000u32.to_le_bytes()); // AddressOfEntryPoint
    let f = scratch("x64.efi", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            "\"boot\":{\"load_address\":null,\"load_offset\":null,\"entry\":null,\"entry_offset\":\"0x3000\"}"
        ),
        "{out}"
    );
}

/// The list of FIT images is a JSON array: no comma before its first element.
#[test]
fn cli_fit_image_list_starts_with_an_image() {
    use dtb::{node, pstr};
    let tree = node(
        "",
        vec![
            node(
                "images",
                vec![
                    node("kernel-1", vec![pstr("type", "kernel")]),
                    node("fdt-1", vec![]),
                ],
            ),
            node("configurations", vec![]),
        ],
    );
    let f = scratch("two.itb", &dtb::build(&tree, &dtb::Opts::default()));
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("\"images\":[{\"name\":\"kernel-1\""), "{out}");
    assert!(out.contains("},{\"name\":\"fdt-1\""), "{out}");
}

/// Where the raw image below keeps `_stext`.
const STEXT: u64 = 0xc030_0000;

/// A raw 32-bit `Image` linked at `base`, as `cli_recovery_arm_base_without_text` in `cli.rs` builds it: `kallsyms`
/// without `_text` or `_end`, `init_uts_ns` naming `machine`, and export tables with one object past the file. The
/// table lists the first `listed` exports by name and gives the right address to the first `agreeing` of them.
fn image32(base: u64, machine: &str, listed: usize, agreeing: usize) -> Vec<u8> {
    const TABLES: usize = 0x8000;
    let mut exports = ksymtab::symbols(STEXT);
    for s in &mut exports {
        if s.name == "jiffies" {
            s.value = 0xc100_0000;
        }
    }
    let mut syms: Vec<_> = exports
        .iter()
        .filter(|s| s.name != "jiffies")
        .take(listed)
        .enumerate()
        .map(|(i, s)| kallsyms::Sym {
            addr: s.value + if i < agreeing { 0 } else { 4 },
            kind: b'T',
            name: s.name.clone(),
        })
        .collect();
    assert_eq!(syms.len(), listed);
    syms.push(kallsyms::Sym {
        addr: STEXT,
        kind: b'T',
        name: "_stext".into(),
    });
    syms.extend(
        kallsyms::symbols(300, STEXT + 0x10_0000, false)
            .into_iter()
            .filter(|s| !s.name.starts_with("_text") && !s.name.starts_with("_stext")),
    );
    syms.sort_by_key(|s| s.addr);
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
    image
}

fn recover(name: &str, image: &[u8]) -> String {
    let f = scratch(name, image);
    String::from_utf8(run(&["--recover", f.to_str().unwrap()]).stdout).unwrap()
}

/// A documented ARM base is believed when at least eight export values equal the `kallsyms` symbol of the same name
/// and they are more than half of those compared.
#[test]
fn cli_recovery_arm_base_needs_eight_and_a_majority() {
    for (listed, agreeing, chosen) in [
        (38, 19, false),
        (38, 20, true),
        (39, 30, true),
        (8, 8, true),
        (7, 7, false),
    ] {
        let out = recover("arm.img", &image32(0xc020_8000, "arm", listed, agreeing));
        if chosen {
            let want = format!("\"values_agreeing\":{agreeing},\"values_compared\":{listed}");
            assert!(out.contains(&want), "{listed} {agreeing}: {out}");
        } else {
            assert!(
                out.contains("\"ksymtab\":{\"found\":false"),
                "{listed} {agreeing}: {out}"
            );
        }
    }
}

/// Memory is taken to run on past the file without `_end` only while an ARM base is being chosen: any other image
/// keeps the export tables bounded by the file.
#[test]
fn cli_recovery_without_end_is_bounded_by_the_file() {
    let out = recover("mips.img", &image32(STEXT, "mips", 39, 39));
    // The table that holds the object past the file is not read; the other one is.
    assert!(
        out.contains("\"ksymtab\":{\"found\":true,\"method\":\"heuristic\",\"exports\":17,"),
        "{out}"
    );
}

/// The names boot.rst gives the special `vid_mode` values.
#[test]
fn cli_video_mode_names() {
    for (mode, line) in [
        (0xfffe_u16, "video mode: 0xfffe (ext)\n"),
        (0xfffd, "video mode: 0xfffd (ask)\n"),
    ] {
        let mut b = vec![0u8; 0x800];
        put(&mut b, 0x1fa, &mode.to_le_bytes());
        put(&mut b, 0x1fe, &0xaa55u16.to_le_bytes());
        put(&mut b, 0x202, b"HdrS");
        put(&mut b, 0x206, &0x020fu16.to_le_bytes());
        let f = scratch("vid.img", &b);
        let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
        assert!(out.contains(line), "{out}");
    }
}

/// A raw table with 8-byte counts, which only 64-bit kernels up to v4.19 have, says where its width came from.
#[test]
fn cli_recovery_width_from_the_count_fields() {
    let spec = kallsyms::Spec {
        order: kallsyms::Order::AddressesFirst,
        encoding: kallsyms::Encoding::Absolute,
        seqs: false,
        count: 8,
        align: 8,
        elf: false,
        ..kallsyms::Spec::v7()
    };
    let mut syms = kallsyms::symbols_for(&spec);
    for s in &mut syms {
        s.name.truncate(100);
    }
    let out = recover("counts.img", &kallsyms::build(&spec, &syms).image);
    assert!(
        out.contains(
            "\"pointer_bytes\":8,\"pointer_width_from\":\"count-fields\",\"count_bytes\":8"
        ),
        "{out}"
    );
}

/// A raw place-relative table whose width only the machine name settles says so.
#[test]
fn cli_recovery_width_from_the_machine_name() {
    let spec = kallsyms::Spec {
        elf: false,
        base: 0x10_0000,
        ..kallsyms::Spec::v7()
    };
    let mut image = kallsyms::build(&spec, &kallsyms::symbols(700, spec.base, false)).image;
    image.resize(image.len().next_multiple_of(8), 0);
    for text in ["Linux", "host", "7.0.0", "#1 SMP", "x86_64", "(none)"] {
        let end = image.len() + 65;
        image.extend_from_slice(text.as_bytes());
        image.resize(end, 0);
    }
    let out = recover("machine.img", &image);
    assert!(
        out.contains("\"pointer_bytes\":8,\"pointer_width_from\":\"uts-machine\""),
        "{out}"
    );
}
