//! Stubs for the arm64, RISC-V, ARM zImage, uImage, FDT and FIT rows of `ROADMAP.md` (M7); each is filled in when its row is built, never deleted.

#[test]
#[ignore = "arm64.header: not built (M7)"]
fn arm64_header() {}

#[test]
#[ignore = "arm64.pe: not built (M7)"]
fn arm64_pe() {}

#[test]
#[ignore = "riscv.header: not built (M7)"]
fn riscv_header() {}

#[test]
#[ignore = "loongarch.header: not built (M7); blocked on a source (docs/sources.md)"]
fn loongarch_header() {}

#[test]
#[ignore = "arm.zimage.header: not built (M7)"]
fn arm_zimage_header() {}

#[test]
#[ignore = "arm.zimage.magic: not built (M7); blocked on a source (docs/sources.md)"]
fn arm_zimage_magic() {}

#[test]
#[ignore = "uimage.header: not built (M7)"]
fn uimage_header() {}

#[test]
#[ignore = "uimage.codes: not built (M7)"]
fn uimage_codes() {}

#[test]
#[ignore = "uimage.multi: not built (M7); blocked on a source (docs/sources.md)"]
fn uimage_multi() {}

#[test]
#[ignore = "fdt.header: not built (M7)"]
fn fdt_header() {}

#[test]
#[ignore = "fdt.walk: not built (M7)"]
fn fdt_walk() {}

#[test]
#[ignore = "fit.configs: not built (M7)"]
fn fit_configs() {}

#[test]
#[ignore = "fit.image: not built (M7)"]
fn fit_image() {}

#[test]
#[ignore = "fit.hash: not built (M7)"]
fn fit_hash() {}
