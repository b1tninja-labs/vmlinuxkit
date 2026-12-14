# vmlinuxkit

Read-only, sans-I/O reader for Linux kernel images. Give it bytes; it tells you what they are, the way `file(1)`
does, and where the compressed payload is. It never decompresses, boots, emulates or executes anything, does no I/O,
uses no `unsafe` and has no dependencies.

Status: **0.1, first slice** (not published; `publish = false`). Recognised today:

| Input | Reported |
|---|---|
| x86 `bzImage`/`zImage` (with or without the EFI stub) | boot protocol version and flags, setup size, version string, preferred address, 32/64-bit, payload range and compression |
| arm64 `Image` (with or without the EFI stub) | endianness, page size, load offset, image size |
| `vmlinux` (ELF) | architecture, width, byte order, file type, entry point |
| 32-bit ARM `zImage` (with or without the EFI stub) | byte order, start and end, header era, appended devicetree |
| EFI zboot image | architecture, compression name, payload range |
| bare PE/EFI image | machine and PE header offset |
| `Image.gz`-style compressed wrapper | the compression format |

The library also searches a stripped `vmlinux` or raw image for its `kallsyms` tables (`Kallsyms::find`) and reports
what it saw (`Kallsyms::evidence`): it is a search, not a parse, and only the v7.0 layout has been checked against a
`System.map`. The exported symbol tables are read by `Ksymtab`, from section names or by a search of a stripped image; a
searched result is evidence, not a parsed field.

The roadmap (`ROADMAP.md`) lists what is not built: rebuilding an ELF with symbols, RISC-V, `uImage`, FIT and unified
kernel images.

## Use

```rust
// Build a minimal arm64 header in memory: 64 bytes with the `ARM\x64` magic at offset 0x38.
let mut image = [0u8; 64];
image[0x10..0x18].copy_from_slice(&0x0020_0000u64.to_le_bytes()); // image_size
image[0x38..0x3c].copy_from_slice(b"ARM\x64");

let report = vmlinuxkit::identify(&image);
assert_eq!(report.kind, vmlinuxkit::Kind::Arm64Image);
assert_eq!(report.arch, Some(vmlinuxkit::Arch::Arm64));
assert_eq!(report.bits, Some(64));
assert_eq!(report.arm64.unwrap().image_size, 0x0020_0000);
```

For an x86 `bzImage` read from disk (the caller does the I/O; the crate only sees the bytes):

```rust,no_run
let data = std::fs::read("vmlinuz")?;
let report = vmlinuxkit::identify(&data);
if let Some(setup) = report.x86 {
    println!("boot protocol {:#06x}", setup.protocol);
    if let Some(v) = setup.version_string {
        println!("{}", String::from_utf8_lossy(v));
    }
}
if let Some(p) = report.payload {
    // `p.offset..p.offset + p.length` is the compressed kernel; hand it to a decompressor of your choice.
    println!("{:?} payload at {}..{}", p.format, p.offset, p.offset + p.length);
}
# Ok::<(), std::io::Error>(())
```

Every offset and length read from the image is checked against the slice first; a header that is cut short gives the
kind with `Report::issue` set, never a panic. The command-line front end in `cli/` (`vmlinuxkit [--json|--text] FILE...`) prints the report as JSON or text; its plan
and status are in `ROADMAP.md`, "The command-line tool".

## Develop

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Sources and what each
format fact was read from: `docs/sources.md`. The roadmap, with the checks each heuristic must pass: `ROADMAP.md`.
