//! The human-readable view of a report.

use std::fmt::Write;
use vmlinuxkit::{Arch, Endian, Kind, PayloadFormat, Report};

fn describe(r: &Report<'_>) -> String {
    match r.kind {
        Kind::X86Boot => "x86 Linux kernel boot image (bzImage)".to_string(),
        Kind::Arm64Image => "arm64 Linux kernel Image".to_string(),
        Kind::RiscvImage => "RISC-V Linux kernel Image".to_string(),
        Kind::Fdt => "flattened devicetree blob".to_string(),
        Kind::Fit => "flattened image tree (FIT)".to_string(),
        Kind::UImage => "U-Boot legacy uImage".to_string(),
        Kind::Uki => "unified kernel image (UKI)".to_string(),
        Kind::Elf => "ELF executable (vmlinux)".to_string(),
        Kind::Pe => "PE/COFF image (EFI)".to_string(),
        Kind::Compressed(c) => format!("compressed file ({c:?})"),
        Kind::Unknown => "not a recognised kernel image".to_string(),
        _ => "other".to_string(),
    }
}

/// Renders a report as lines of `name: value`, omitting what the image does not say.
#[must_use]
pub fn render(file: &str, r: &Report<'_>) -> String {
    let mut o = format!("{file}: {}\n", describe(r));
    if let Some(a) = r.arch {
        let name = match a {
            Arch::X86 => "x86".to_string(),
            Arch::Arm => "arm".to_string(),
            Arch::Arm64 => "arm64".to_string(),
            Arch::RiscV => "riscv".to_string(),
            Arch::LoongArch => "loongarch".to_string(),
            Arch::Other(m) => format!("machine {m:#x}"),
            _ => "other".to_string(),
        };
        let _ = writeln!(o, "  architecture: {name}");
    }
    if let Some(b) = r.bits {
        let _ = writeln!(o, "  bits: {b}");
    }
    match r.endian {
        Some(Endian::Little) => o.push_str("  byte order: little-endian\n"),
        Some(Endian::Big) => o.push_str("  byte order: big-endian\n"),
        _ => {}
    }
    if let Some(x) = &r.x86 {
        let _ = writeln!(
            o,
            "  boot protocol: {}.{:02}",
            x.protocol >> 8,
            x.protocol & 0xff
        );
        let _ = writeln!(o, "  setup sectors: {}", x.setup_sects());
        if let Some(v) = x.version_string {
            let _ = writeln!(o, "  version: {}", String::from_utf8_lossy(v));
        }
        if let Some(a) = x.pref_address {
            let _ = writeln!(o, "  preferred load address: {a:#x}");
        }
    }
    if let Some(a) = &r.arm64 {
        let _ = writeln!(o, "  load offset: {:#x}", a.effective_text_offset());
        let _ = writeln!(o, "  image size: {}", a.image_size);
    }
    if let Some(e) = &r.elf {
        let _ = writeln!(o, "  entry point: {:#x}", e.entry);
    }
    if let Some(p) = &r.efi_stub {
        let _ = writeln!(
            o,
            "  EFI stub: PE header at {:#x}, machine {:#06x}",
            p.pe_offset, p.machine
        );
    }
    if let Some(p) = &r.payload {
        let fmt = match p.format {
            PayloadFormat::Compressed(c) => format!("{c:?}"),
            PayloadFormat::Elf => "uncompressed ELF".to_string(),
            _ => "unknown".to_string(),
        };
        let _ = writeln!(
            o,
            "  payload: {fmt}, bytes {}..{}",
            p.offset,
            p.offset + p.length
        );
    }
    if let Some(e) = r.issue {
        let _ = writeln!(o, "  warning: {e}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_has_one_line() {
        assert_eq!(
            render("f", &vmlinuxkit::identify(b"zz")),
            "f: not a recognised kernel image\n"
        );
    }
}
