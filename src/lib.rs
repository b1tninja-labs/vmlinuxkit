#![doc = include_str!("../README.md")]
#![no_std]

mod arm;
mod arm64;
mod bytes;
mod elf;
mod error;
mod fdt;
mod fit;
mod ident;
mod kernel_info;
mod loader;
mod payload;
mod pe;
mod riscv;
mod pe_image;
mod x86;
mod x86_efi;

pub use arm::ArmZImage;
pub use arm64::{Arm64Header, PageSize};
pub use bytes::Endian;
pub use elf::{ElfHeader, ElfType};
pub use error::Error;
pub use fdt::{
    Children, Event, Fdt, FdtHeader, MAX_DEPTH, Node, Properties, Property, Reservation,
    Reservations, Walk,
};
pub use fit::{Configuration, Configurations, Fit, FitImage, Hash, Hashes, ImageData, Images};
pub use ident::{Arch, Kind, Report, identify};
pub use kernel_info::KernelInfo;
pub use loader::BootLoader;
pub use payload::{Compression, Payload, PayloadFormat, sniff_payload, sniff_wrapper};
pub use pe::PeHeader;
pub use riscv::RiscvHeader;
pub use pe_image::{CompatEntries, CompatEntry, PeImage, PeSection};
pub use x86::{LoadFlags, X86Setup, XLoadFlags};
pub use x86_efi::EfiHandover;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "vmlinuxkit");
    }
}
