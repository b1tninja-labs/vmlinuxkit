# Changelog

## Unreleased (0.1.0, not published)

- M0 (2026-12-05): sources recorded in `docs/sources.md`, layout facts in `docs/facts-*.md`, `ROADMAP.md` with 95 rows.
- First slice: `identify` for x86 bzImage (setup header, protocol-gated fields, version string, payload location and
  format), arm64 `Image`, ELF `vmlinux`, bare PE/EFI images and compressed wrappers; the `vmlinuxkit` command in `cli/`
  that prints the report as JSON or text (`--json`, `--text`, hand-rolled arguments, exit codes 0/1/2, 256 MiB cap).
- crates.io preparation: `repository`, keywords, categories, an `include` allow-list, `release.yml`, `docs/publishing.md`.
- Nothing is published; `publish = false`.
