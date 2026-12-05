//! Read-only, sans-I/O reader for Linux kernel images: vmlinux, x86 bzImage and its compressed payload, arm64 Image, zImage, uImage and FIT, EFI stub images and unified kernel images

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
