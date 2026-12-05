# vmlinuxkit

Read-only, sans-I/O reader for Linux kernel images: vmlinux, x86 bzImage and its compressed payload, arm64 Image, zImage, uImage and FIT, EFI stub images and unified kernel images

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add vmlinuxkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
