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
- M6 and M4 slice (2026-12-05): `Banner` (a version banner split into release, user, host, compiler, linker, UTS version, build
  number, SMP and preempt flags) and `find_banner` / `find_banners` (a bounded search that prefers the final banner over the
  placeholder a kernel links first); `Vmlinux` (program headers, `PT_LOAD` segments, entry, link base) and `Notes` (the
  `PT_NOTE` notes, with the Linux build salt, GNU build-id and Xen PVH notes decoded). The command prints the x86 loader, EFI
  handover and `kernel_info`, the PE section names, the RISC-V, devicetree and uImage headers, and for a `vmlinux` its link
  base, segments, notes and banner.
- M5 slice (2026-12-13): `Ksymtab` reads `__ksymtab` (and `_gpl`, `__kcrctab`, `__kflagstab`) by section name or by a
  search of the loaded bytes, and `find_ksym_strings` lists candidate string tables.

- M4 kallsyms (2026-12-13): `Kallsyms::find` / `find_with_base` recover the symbol table from a stripped `vmlinux` or
  raw image (every layout from before v4.6 to v7.x, both byte orders, 32 and 64-bit) and report the evidence; symbols
  are decoded lazily with no allocation. Checked against `System.map` on a 7.3 x86-64 kernel; older layouts on synthetic
  images only, and their rows stay open.

- Frame headers without decompression: xz Stream Header and Footer (`XzStream`), the `.lzma` header (`LzmaHeader`), the
  LZ4 frame descriptor (`Lz4FrameHeader`) and the LZ4 legacy block chain (`Lz4LegacyBlocks`). bzip2 and lzo are not read.
- Nothing is published; `publish = false`.
- M6: `find_uts_name` (`init_uts_ns`), `find_ikconfig` with `IkConfig::text`, `find_xz_streams` (kheaders candidates)
  and `version_agreement`.
- Fixed: a `bzImage` at rest (`type_of_loader` 0, no boot loader ran) was reported as loaded by LILO; it is now unset
  (`BootLoader::is_unset`, `boot loader: not set`, `null` id and name in JSON).
