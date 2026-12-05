# Changelog

## Unreleased (0.1.0, not published)

- M0 (2026-12-05): sources recorded in `docs/sources.md`, layout facts in `docs/facts-*.md`, `ROADMAP.md` with 95 rows.
- First slice: `identify` for x86 bzImage (setup header, protocol-gated fields, version string, payload location and
  format), arm64 `Image`, ELF `vmlinux`, bare PE/EFI images and compressed wrappers; the `vmlinuxkit` command in `cli/`
  that prints the report as JSON or text (`--json`, `--text`, hand-rolled arguments, exit codes 0/1/2, 256 MiB cap).
- crates.io preparation: `repository`, keywords, categories, an `include` allow-list, `release.yml`, `docs/publishing.md`.
- M7 slice (2026-12-05): the arm64 header gains its code words; the RISC-V `Image` header; a no-allocation flattened
  devicetree reader (`Fdt`: header, reservation block, structure walk, node and property lookup, depth cap 64) and a FIT view
  over it (`Fit`: configurations, default kernel, image nodes, inline and external data, declared hashes); the 32-bit ARM
  `zImage` magic and words. `identify` reports `Kind::RiscvImage`, `Kind::Fdt` and `Kind::Fit`. Hash checking is not built.
- Nothing is published; `publish = false`.
