//! A small JSON writer for [`vmlinuxkit::Report`]; no dependency.

use std::fmt::Write;
use vmlinuxkit::{Arch, Compression, ElfType, Endian, Kind, PageSize, PayloadFormat, Report};

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn compression(c: Compression) -> &'static str {
    match c {
        Compression::Gzip => "gzip",
        Compression::Bzip2 => "bzip2",
        Compression::Lzma => "lzma",
        Compression::Xz => "xz",
        Compression::Lzo => "lzo",
        Compression::Lz4 => "lz4",
        Compression::Zstd => "zstd",
        _ => "other",
    }
}

fn kind(k: Kind) -> String {
    match k {
        Kind::X86Boot => "x86-boot".into(),
        Kind::Arm64Image => "arm64-image".into(),
        Kind::RiscvImage => "riscv-image".into(),
        Kind::Fdt => "fdt".into(),
        Kind::Fit => "fit".into(),
        Kind::UImage => "uimage".into(),
        Kind::Uki => "uki".into(),
        Kind::Elf => "elf".into(),
        Kind::Pe => "pe".into(),
        Kind::Compressed(c) => format!("compressed-{}", compression(c)),
        Kind::Unknown => "unknown".into(),
        _ => "other".into(),
    }
}

fn arch(a: Arch) -> String {
    match a {
        Arch::X86 => "x86".into(),
        Arch::Arm => "arm".into(),
        Arch::Arm64 => "arm64".into(),
        Arch::RiscV => "riscv".into(),
        Arch::LoongArch => "loongarch".into(),
        Arch::Other(m) => format!("machine-{m:#06x}"),
        _ => "other".into(),
    }
}

/// Renders one report as a single-line JSON object. Absent facts are `null`.
#[allow(clippy::too_many_lines)] // one flat field-by-field writer reads better than nine helpers
pub fn render(file: &str, r: &Report<'_>) -> String {
    let mut o = String::from("{\"file\":");
    string(&mut o, file);
    let _ = write!(o, ",\"kind\":\"{}\"", kind(r.kind));
    match r.arch {
        Some(a) => {
            let _ = write!(o, ",\"arch\":\"{}\"", arch(a));
        }
        None => o.push_str(",\"arch\":null"),
    }
    match r.bits {
        Some(b) => {
            let _ = write!(o, ",\"bits\":{b}");
        }
        None => o.push_str(",\"bits\":null"),
    }
    o.push_str(match r.endian {
        Some(Endian::Little) => ",\"endian\":\"little\"",
        Some(Endian::Big) => ",\"endian\":\"big\"",
        Some(_) | None => ",\"endian\":null",
    });
    match &r.x86 {
        Some(x) => {
            let _ = write!(
                o,
                ",\"x86\":{{\"boot_protocol\":\"{}.{:02}\",\"setup_sects\":{},\"loaded_high\":{},\"relocatable\":{}",
                x.protocol >> 8,
                x.protocol & 0xff,
                x.setup_sects(),
                x.loadflags.loaded_high,
                x.relocatable.map_or("null".to_string(), |b| b.to_string()),
            );
            if let Some(v) = x.version_string {
                o.push_str(",\"version\":");
                string(&mut o, &String::from_utf8_lossy(v));
            }
            if let Some(a) = x.pref_address {
                let _ = write!(o, ",\"pref_address\":\"{a:#x}\"");
            }
            if let Some(f) = x.xloadflags {
                let _ = write!(
                    o,
                    ",\"kernel_64\":{},\"efi_handover_64\":{}",
                    f.kernel_64, f.efi_handover_64
                );
            }
            o.push('}');
        }
        None => o.push_str(",\"x86\":null"),
    }
    match &r.arm64 {
        Some(a) => {
            let page = match a.page_size {
                PageSize::Unspecified => "unspecified",
                PageSize::K4 => "4k",
                PageSize::K16 => "16k",
                PageSize::K64 => "64k",
                _ => "other",
            };
            let _ = write!(
                o,
                ",\"arm64\":{{\"text_offset\":\"{:#x}\",\"image_size\":{},\"page_size\":\"{page}\"}}",
                a.effective_text_offset(),
                a.image_size
            );
        }
        None => o.push_str(",\"arm64\":null"),
    }
    match &r.elf {
        Some(e) => {
            let ty = match e.file_type {
                ElfType::Executable => "exec".to_string(),
                ElfType::Dynamic => "dyn".to_string(),
                ElfType::Relocatable => "rel".to_string(),
                ElfType::Other(n) => format!("{n:#x}"),
                _ => "other".to_string(),
            };
            let _ = write!(
                o,
                ",\"elf\":{{\"type\":\"{ty}\",\"machine\":{},\"entry\":\"{:#x}\"}}",
                e.machine, e.entry
            );
        }
        None => o.push_str(",\"elf\":null"),
    }
    match &r.efi_stub {
        Some(p) => {
            let _ = write!(
                o,
                ",\"efi_stub\":{{\"pe_offset\":{},\"machine\":\"{:#06x}\"}}",
                p.pe_offset, p.machine
            );
        }
        None => o.push_str(",\"efi_stub\":null"),
    }
    match &r.payload {
        Some(p) => {
            let fmt = match p.format {
                PayloadFormat::Compressed(c) => compression(c),
                PayloadFormat::Elf => "elf",
                PayloadFormat::Unknown | _ => "unknown",
            };
            let _ = write!(
                o,
                ",\"payload\":{{\"offset\":{},\"length\":{},\"format\":\"{fmt}\"}}",
                p.offset, p.length
            );
        }
        None => o.push_str(",\"payload\":null"),
    }
    match r.issue {
        Some(e) => {
            o.push_str(",\"issue\":");
            string(&mut o, &e.to_string());
        }
        None => o.push_str(",\"issue\":null"),
    }
    o.push('}');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_is_valid_json_with_nulls() {
        let r = vmlinuxkit::identify(b"x");
        assert_eq!(
            render("a\"b\\c", &r),
            r#"{"file":"a\"b\\c","kind":"unknown","arch":null,"bits":null,"endian":null,"x86":null,"arm64":null,"elf":null,"efi_stub":null,"payload":null,"issue":null}"#
        );
    }

    #[test]
    fn elf_fields_are_rendered() {
        let mut d = vec![0u8; 64];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[16] = 2;
        d[18] = 62;
        d[24..32].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
        let s = render("v", &vmlinuxkit::identify(&d));
        assert!(
            s.contains(r#""kind":"elf","arch":"x86","bits":64,"endian":"little""#),
            "{s}"
        );
        assert!(
            s.contains(r#""elf":{"type":"exec","machine":62,"entry":"0xffffffff81000000"}"#),
            "{s}"
        );
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut o = String::new();
        string(&mut o, "a\u{1}b\n");
        assert_eq!(o, "\"a\\u0001b\\n\"");
    }
}
