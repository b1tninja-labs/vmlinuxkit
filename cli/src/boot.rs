//! Where an image asks to be loaded and entered: only what the image states or a documented boot rule derives
//! from it. `docs/sources.md`, "Load address and entry in the command-line tool", names the rule behind each value.

use vmlinuxkit::{Arch, Error, Fit, Kind, LoongArchHeader, PeImage, Report};

/// Where the protected-mode code of a `bzImage` (`LOADED_HIGH`) and of an older `zImage` is loaded.
const X86_LOAD_HIGH: u64 = 0x10_0000;
const X86_LOAD_LOW: u64 = 0x1_0000;
/// The 64-bit entry point of an x86 kernel, from the start of the loaded protected-mode code.
const X86_ENTRY_64: u64 = 0x200;

/// Each value is `None` when neither the image nor a rule gives it.
#[derive(Debug, Default, Clone, Copy)]
pub struct Boot {
    /// The absolute address the image is loaded at.
    pub load_address: Option<u64>,
    /// The load position relative to a base that the boot loader chooses.
    pub load_offset: Option<u64>,
    /// The absolute address of the entry point.
    pub entry: Option<u64>,
    /// The entry point counted from the place the image is loaded at.
    pub entry_offset: Option<u64>,
    /// Why the values could not be read from a FIT.
    pub issue: Option<Error>,
}

/// `load` and `entry` of the kernel image of a FIT's default configuration.
fn fit(data: &[u8]) -> Boot {
    match Fit::parse(data).and_then(|f| f.default_kernel()) {
        Ok(Some(k)) => Boot {
            load_address: k.load,
            entry: k.entry,
            ..Boot::default()
        },
        Ok(None) => Boot::default(),
        Err(e) => Boot {
            issue: Some(e),
            ..Boot::default()
        },
    }
}

impl Boot {
    pub fn gather(r: &Report<'_>, data: &[u8], pe: Option<&PeImage<'_>>) -> Self {
        let mut b = Self::default();
        match r.kind {
            Kind::X86Boot => {
                if let Some(x) = &r.x86 {
                    b.load_address = Some(if x.loadflags.loaded_high {
                        X86_LOAD_HIGH
                    } else {
                        X86_LOAD_LOW
                    });
                    b.entry = Some(u64::from(x.code32_start));
                    if x.xloadflags.is_some_and(|f| f.kernel_64) {
                        b.entry_offset = Some(X86_ENTRY_64);
                    }
                }
            }
            Kind::Arm64Image => {
                if let Some(h) = &r.arm64 {
                    b.load_offset = Some(h.effective_text_offset());
                    b.entry_offset = Some(0);
                }
            }
            Kind::RiscvImage => {
                if let Some(h) = &r.riscv {
                    b.load_offset = Some(h.text_offset);
                    // U-Boot's `booti` enters at the first byte of the image it accepts: one with `magic2` and a
                    // non-zero `image_size`.
                    b.entry_offset = (h.has_magic2 && h.image_size != 0).then_some(0);
                }
            }
            Kind::ArmZImage => {
                if let Some(h) = &r.arm_zimage {
                    // A position-independent zImage stores 0: it names no address.
                    b.load_address = (h.start != 0).then(|| u64::from(h.start));
                    b.entry_offset = Some(0);
                }
            }
            Kind::UImage => {
                if let Some(u) = &r.uimage {
                    b.load_address = Some(u64::from(u.load));
                    b.entry = Some(u64::from(u.entry));
                }
            }
            Kind::Fit => return fit(data),
            // A zero e_entry means the file has no entry point.
            Kind::Elf => b.entry = r.elf.map(|e| e.entry).filter(|&e| e != 0),
            Kind::Zboot | Kind::Pe | Kind::Uki => {
                let loongarch = (r.kind == Kind::Pe && r.arch == Some(Arch::LoongArch))
                    .then(|| LoongArchHeader::parse(data).ok())
                    .flatten();
                if let Some(h) = loongarch {
                    b.load_offset = Some(h.load_offset);
                    b.entry = Some(h.kernel_entry);
                } else {
                    b.entry_offset = pe.map(|p| u64::from(p.entry_rva)).filter(|&v| v != 0);
                    // `ImageBase` is only a preference unless the image cannot be relocated.
                    b.load_address = pe
                        .filter(|p| p.relocs_stripped())
                        .and_then(PeImage::image_base)
                        .filter(|&v| v != 0);
                    b.entry = b
                        .load_address
                        .zip(b.entry_offset)
                        .and_then(|(base, rva)| base.checked_add(rva));
                }
            }
            _ => {}
        }
        b
    }

    /// The values that are present, with the label `--text` gives each.
    pub fn present(&self) -> impl Iterator<Item = (&'static str, u64)> {
        [
            ("load address", self.load_address),
            ("load offset", self.load_offset),
            ("entry point", self.entry),
            ("entry offset", self.entry_offset),
        ]
        .into_iter()
        .filter_map(|(name, v)| v.map(|v| (name, v)))
    }
}
