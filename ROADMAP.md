# vmlinuxkit roadmap: the obligation matrix and the open decisions

Written 2026-12-05 (M0). `vmlinuxkit` is a Rust library crate: a read-only, sans-I/O reader for Linux kernel images.
`PLAN.md` holds the scope, `docs/sources.md` the source spine, and `docs/facts-boot.md`, `docs/facts-kallsyms.md` and
`docs/facts-tools.md` the layout facts the rows cite. Rows are `Status | Obligation | Anchor | Test`, the grammar
`projecthub sync` reads for Rust projects; the row id leads the Obligation cell and the milestone closes it. Nothing is
built: every row is `[open]` and every named test is an `#[ignore]` stub under `tests/` whose reason names the row id.
Stubs are filled in when the row is built and never deleted. A row becomes `[ok]` only when its tests exist, pass, and
were shown to fail once when the behaviour was broken (mutation run, then reverted).

**Real kernel seen locally.** The owner's WSL2 kernel (`C:\Program Files\WSL\tools\kernel`, a 15.9 MB x86-64 bzImage,
protocol 2.15, gzip payload, release 6.6.87.2) was read, never copied or committed, to check the first slice: the version
string pointer, the payload range (the gzip stream ends exactly at `payload_offset + payload_length`, inflates to an ELF
`vmlinux` whose banner agrees with the header string), `setup_sects`, the PE stub (`e_lfanew` 0x40, machine 0x8664) and the
loader flags. The ignored test `x86_real` re-runs the checks on demand (`VMLINUXKIT_REAL_BZIMAGE=<path> cargo test --test
x86 x86_real -- --ignored`). It is one kernel, so `x86.real` and `ident.real` stay `[open]`: R2 to R6 are still needed. The same kernel's inflated `vmlinux` (produced with a short script outside the repository) was also read for `meta.banner-find`, `vmlinux.elf` and `vmlinux.notes` (ignored tests `meta_banner_real` and `vmlinux_real`, which read `VMLINUXKIT_REAL_VMLINUX`).

Each Obligation carries one tag:

- `[parse]` reads a documented header or table. The source states the layout; the test is a hand-built image from it.
- `[heuristic]` is a search, not a parse (see "How a heuristic is validated").
- `[real input]` cannot be closed without a file the owner supplies (see "Real inputs needed").
- `[blocked]` waits for a source that is not in the corpus yet (`docs/sources.md`, "ADDITIONAL BODIES OF WORK").

## Milestones

| Milestone | Ends with | Rows |
|---|---|---|
| M0 | Sources found and recorded, roadmap written, owner decisions D1 to D5 asked | none |
| M1 | The file(1)-style answer: kind, architecture, endianness, protocol, compression, entry, version | `ident.*`, `cli.*` (identification part) |
| M2 | x86 setup header read in full | `x86.*` |
| M3 | Compressed payload located and its format named; decompressor seam | `payload.*` |
| M4 | vmlinux link base; kallsyms recovered from a stripped image | `vmlinux.*`, `kallsyms.*` |
| M5 | `__ksymtab` and `__kcrctab` recovered | `ksymtab.*` |
| M6 | Banner, IKCONFIG; stripped image rebuilt as an ELF with symbols | `meta.*`, `rebuild.*` |
| M7 | arm64, RISC-V, ARM zImage, uImage, FDT and FIT | `arm64.*`, `riscv.*`, `arm.*`, `uimage.*`, `fdt.*`, `fit.*` |
| M8 | Unified kernel images over pekit | `uki.*` |

The owner's first focus is M1 (what kind of kernel image is this, as file(1) answers) and the capability of
vmlinux-to-elf, which is M4 to M6: find the kallsyms tables and the export tables in an image with no symbols, recover
the banner and embedded config, and write an ELF with a symbol table. The ladder runs M1 to M8 in that order because M4
needs M3 (the payload must be found and handed to the caller's decompressor) and M2.

## How a heuristic is validated

Recovering kallsyms or `__ksymtab` from a stripped image is a search over bytes for structures the kernel emits; no
header says where they are. A heuristic row is accepted only when all three checks pass:

1. **Independent synthetic emitter.** A test-only writer (`tests/common`) builds each layout variant from the description
   in `docs/facts-kallsyms.md`, never from the search code, and the search must recover it exactly. This proves the code
   agrees with the description of the structure, nothing more.
2. **Real ground truth.** For a real kernel the recovered set must equal the build's own record: kallsyms against
   `System.map` (same count, same type, name and address for every symbol, documented exclusions only), exports against
   `Module.symvers`, the banner against the version string in the setup header and `/proc/version`, IKCONFIG against
   the `.config` the distribution ships. One real kernel per layout generation (input R7), because the layout changed at
   v4.6, v4.20, v6.1, v6.2, v6.4, v6.11, v6.15 and v7.0.
3. **Negative controls.** Random bytes, an image with no kallsyms, truncation, a corrupted marker and a table with a
   flipped length each return a typed not-found or a partial result with the reason, never a wrong table silently. Every
   search is bounded by the image size, and no count or length from the image sizes a loop or allocation before it is
   checked against the image and a cap.

A heuristic row stays `[open]` until step 2 has run on a real kernel; passing step 1 alone is not enough.

## Owner decisions

| # | Decision | Recommended |
|---|---|---|
| D1 | Path dependencies on `elfreader` and `pekit`, or a trait seam that keeps this crate dependency-free. Neighbour finding: neither crate offers what this crate needs without work (pekit has no section lookup by name, no section bytes, no entry point or lfanew accessor; elfreader never writes) | Seam: define `ByteSource` and small views here, adapters in a separate facade, decide when the first row needs a section (`x86.pe`, `vmlinux.elf`) |
| D2 | Decompressors: a caller-supplied trait only, or Rust decompressors written in this workspace | Trait only (`payload.decompress-seam`). Real kernels need six formats, and four of them have no specification in any corpus |
| D3 | Is rebuilding an ELF in scope (`rebuild.*`)? It is the second half of vmlinux-to-elf and no ELF writer exists in the workspace; output would be a `Vec<u8>`, never a file | In scope, last (M6), as a pure function from recovered tables to bytes |
| D4 | Wrapper formats vmlinux-to-elf accepts, such as Android `boot.img`, and openWrt kernels | Out of scope until asked; `bootkit` is the neighbour |
| D5 | Architectures beyond x86, arm, arm64, RISC-V and LoongArch: vmlinux-to-elf claims MIPS, PowerPC, SPARC, SH, ARC and infers the ISA from function prologues | Report them through ELF and kallsyms only; no header rows without a read header source (`ident.other-arch`) |
| D6 | Whether the owner approves downloading any real kernel; none was downloaded | Owner supplies files (below) |

The crate name is the owner's open question and is not touched here.

## Real inputs needed from the owner

None were downloaded. Each is a file the owner supplies or approves downloading; size and provenance recorded when received.

| Id | Input | Closes |
|---|---|---|
| R1 | A distribution x86-64 `vmlinuz` (bzImage) with its exact `vmlinux`, `System.map`, `Module.symvers` and `.config` (distribution debug or devel packages) | `ident.real`, `x86.real`, `x86.hdr.setup-sects`, `ksymtab.real`, `kallsyms.system-map` |
| R2 | Further x86 bzImages whose payload is gzip, xz, zstd (and, if easily found, lz4 or bzip2) | `payload.sniff-scan`, `x86.real` |
| R3 | An arm64 `Image` and `Image.gz`, plus an EFI zboot arm64 `vmlinuz`, with `vmlinux` and `System.map` | `ident.real`, `vmlinux.base`, `ident.zboot` |
| R4 | A UKI (Fedora, Arch or systemd-ukify built) | `uki.real` |
| R5 | A 32-bit ARM `zImage` with its DTB | `ident.arm-zimage`, `arm.zimage.*` |
| R6 | A legacy `uImage` and a FIT image (built with `mkimage`) | `uimage.*`, `fit.*` |
| R7 | Stripped-vmlinux samples with a matching `System.map`, one per kallsyms layout generation: pre-4.6, 4.6 to 6.3, 6.4 to 6.14 on x86-64 SMP (ABSOLUTE_PERCPU), 6.15 to 6.19, 7.0 and later, plus one big-endian or 32-bit architecture and one non-prel32 architecture | every `kallsyms.*`, `ksymtab.*`, `rebuild.from-kallsyms` |
| R8 | One kernel with `CONFIG_IKCONFIG` and one with `CONFIG_MODVERSIONS` off, and one without kallsyms (negative control) | `meta.ikconfig`, `ksymtab.kcrctab`, `kallsyms.negative` |

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `ident.kind`: [parse] Classify a byte slice from signatures only, probing in a fixed order: the x86 setup signature (so a bzImage that starts with an EFI stub's `MZ` is still an x86 kernel), the arm64 magic, an ELF header, a bare PE image, then a compressed wrapper; Unknown otherwise. The remaining probes are their own rows (`ident.riscv`, `ident.arm-zimage`, `ident.uimage`, `ident.fdt-fit`) (M1) | facts-boot §6, §1a, §2, §3, §4, §7, §8a | `ident::ident_kind` |
| [ok] | `ident.report`: [parse] A file(1)-style `Report`: kind, architecture, bit width, byte order, x86 boot protocol version and flags, payload range and compression, ELF entry point, x86 kernel version string, and the first error met while reading a header whose signature matched. The build banner is `meta.banner-find`; load addresses are in the nested headers (`pref_address`, `text_offset`) (M1) | facts-tools §6 (field list), facts-boot | `ident::ident_report` |
| [ok] | `ident.x86`: [parse] x86 setup header detected by `0xAA55` at 0x1FE and `HdrS` at 0x202, never by offset 0; pre-2.00 images without the signature reported as old zImage/bzImage (M1) | facts-boot §1a, §1e | `ident::ident_x86` |
| [ok] | `ident.pe-front`: [parse] `MZ`, `e_lfanew` at 0x3C, `PE` and two NULs there, and the COFF machine, giving architecture and width (x86, x86-64, ARM, arm64, RISC-V 64, LoongArch 64 as listed in the PE format text); a PE that is also an x86 or arm64 kernel is reported as that kernel with the stub. Sections and a `.linux` UKI are `uki.detect` (M1) | facts-boot §6, §9; UEFI 2.11 §2.1.1 | `ident::ident_pe_front` |
| [ok] | `ident.arm64`: [parse] arm64 Image by `ARM\x64` at 0x38; endianness and page size from the flags; image_size 0 means a pre-3.17 image (M1) | facts-boot §2 | `ident::ident_arm64` |
| [ok] | `ident.riscv`: [parse] RISC-V Image by magic2 at 0x38 (old `RISCV` magic accepted as deprecated); endianness from flags; header version (M1) | facts-boot §4 | `ident::ident_riscv` |
| [open] | `ident.arm-zimage`: [parse] ARM zImage by the word at 0x24; endianness from the word at 0x30; start and end words give the size; era class as file(1) reports it. The magic is now confirmed (row `arm.zimage.magic`); the probe is not wired into `identify` yet (M1) | facts-boot §3; facts-tools §6 | `ident::ident_arm_zimage` |
| [ok] | `ident.uimage`: [parse] Legacy uImage by magic 0x27051956 (big-endian); os, arch, type and compression names from the code tables; name, load and entry (M1) | facts-boot §7; sources.md "uImage re-verified" | `uimage::ident_uimage` |
| [ok] | `ident.fdt-fit`: [parse] FDT by magic 0xd00dfeed; a FIT is an FDT whose root has `images` and `configurations` nodes (M1) | facts-boot §8a, §8b | `ident::ident_fdt_fit` |
| [ok] | `ident.elf`: [parse] ELF vmlinux: e_machine, class, byte order, ET_EXEC or ET_DYN, entry point, from the ELF header only; the full read is `elfreader`'s (M1) | gABI 4.eheader; psABIs | `ident::ident_elf` |
| [ok] | `ident.wrapper`: [parse] A compressed wrapper (`Image.gz`, `vmlinuz`, `zImage` payload) identified by the leading compression signature and reported as `compressed(<format>)` without decompressing (M1) | facts-boot §10 | `ident::ident_wrapper` |
| [open] | `ident.zboot`: [blocked] EFI zboot images (arm64, RISC-V, LoongArch) reported with target architecture and compression. Blocked: the header layout is not in `docs/sources.md` (M1) | facts-tools §6; sources.md (zboot not read) | `ident::ident_zboot` |
| [open] | `ident.other-arch`: [blocked] Kernels of MIPS, PowerPC, s390, SH, SPARC, ARC: reported through ELF or kallsyms only until a header source is read (owner decision D5) (M1) | facts-tools §2, §6 | `ident::ident_other_arch` |
| [ok] | `ident.hostile`: [parse] Every probe on truncated, empty and one-byte-short inputs returns Unknown or a typed error; no panic and no allocation sized by a field (M1) | AGENTS.md invariants | `ident::ident_hostile` |
| [open] | `ident.real`: [real input] Every real input R1 to R6 is identified as its true kind and arch; the Report matches `file(1)` field for field on the x86 and arm64 samples (real input) (M1) | facts-tools §6; inputs R1 to R6 | `ident::ident_real` |
| [ok] | `x86.hdr.fields`: [parse] Typed reader for the header fields a kernel fills (0x1F1 to 0x268, every one except the fields the boot loader sets), each gated on the protocol version that introduced it; fields newer than the image's version read as absent (M2) | facts-boot §1a, §1d | `x86::x86_hdr_fields` |
| [ok] | `x86.hdr.setup-sects`: [parse] `setup_sects` 0 means 4 and the protected-mode code starts at (n+1)*512. The `header.S` comment that the field stores 'minus one' is wrong against boot.rst; settled on 2026-12-05 on a real bzImage, whose compressed payload starts exactly at (n+1)*512 plus payload_offset (M2) | facts-boot §1a, §1e | `x86::x86_hdr_setup_sects` |
| [ok] | `x86.hdr.version-string`: [parse] kernel_version string at file offset 0x200 plus the u16 at 0x20E, NUL-terminated and bounds-checked against setup size and file length (M2) | facts-boot §1a, §1i | `x86::x86_hdr_version_string` |
| [ok] | `x86.hdr.loadflags`: [parse] loadflags and xloadflags decoded into named bools; unknown bits kept raw (M2) | facts-boot §1b, §1c | `x86::x86_hdr_loadflags` |
| [ok] | `x86.hdr.loader`: [parse] type_of_loader, ext_loader_ver and ext_loader_type decoded to the loader table (`0xE` plus ext type + 0x10; version widened by ext_loader_ver); unknown ids reported as numbers; 0xFF undefined; extended fields absent before 2.02; an all-zero type and version (a file at rest) is unset, not LILO (M2) | facts-boot §1h; boot.rst v6.12/v6.18, re-verified in `docs/sources.md` | `x86::x86_hdr_loader` |
| [ok] | `x86.hdr.sizes`: [parse] syssize (16-byte paragraphs, 4 bytes only from 2.04), init_size, pref_address, kernel_alignment, min_alignment and cmdline_size surfaced with version gating (M2) | facts-boot §1a | `x86::x86_hdr_sizes` |
| [ok] | `x86.pe`: [parse] A bzImage with `MZ`: PE header at e_lfanew, section table (`.setup`, `.text`, `.data`, optional `.compat` and `.sbat`); entry (RVA and file offset) and EFI handover offsets reported. Done with a small in-crate section-table reader (no `pekit` dependency; D1 stays open for the other PE rows); hostile cases in `x86::x86_pe_hostile` (M2) | facts-boot §1e; header.S v6.6/v6.12/v6.18; pe-format; re-verified in `docs/sources.md` | `x86::x86_pe` |
| [ok] | `x86.kernel-info`: [parse] `kernel_info` at kernel_info_offset from the protected-mode start: `LToP` magic, size, size_total, setup_type_max (only when size >= 16), variable data bounded by size_total and the file (M2) | facts-boot §1f; boot.rst v6.12/v6.18, re-verified in `docs/sources.md` | `x86::x86_kernel_info` |
| [ok] | `x86.hostile`: [parse] Offsets and sizes in the header (kernel_version pointer, payload range, kernel_info_offset) are checked against the file and a cap before use (M2) | AGENTS.md invariants | `x86::x86_hostile` |
| [open] | `x86.real`: [real input] On real bzImages (R1, R2) every parsed field equals what the distribution's tooling reports; the protocol version and version string agree with the matching vmlinux banner (M2). Evidence so far, not enough to close: the WSL2 6.6.87.2, Alpine 7.3.7 (x86-64) and Tiny Core 6.18.35 (32-bit) `bzImage` files parse (`x86_real` passed on the last two on 2026-12-13, on the first on 2026-12-05) and their version strings agree with the inflated `vmlinux` banners; no parsed field has been compared with the output of distribution tooling | inputs R1, R2 | `x86::x86_real` |
| [ok] | `payload.locate`: [parse] x86 compressed payload range from payload_offset and payload_length (2.08+), validated inside the image; the end of the protected-mode image from syssize (M3) | facts-boot §1a, §10 | `payload::payload_locate` |
| [ok] | `payload.sniff`: [parse] Compression format from the leading bytes at a known offset: gzip, bzip2, lzma, xz, lzo, lz4 (legacy frame), zstd; two-byte match reported with the longer signature check when the format has one (M3) | facts-boot §10; facts-kallsyms §5 | `payload::payload_sniff` |
| [open] | `payload.sniff-scan`: [heuristic] When no header gives the payload (old or unusual images), scan for the longer signatures and report every candidate offset with the format. The scan is a search: it is validated by decompressing at the offset and finding an ELF header, supplied through the caller's decompressor (real input R1, R2, R3) (M3). Built as `PayloadScan` (capped, bounded by the image, evidence per candidate). Legs 1 and 3 pass (independent emitter, negative controls); leg 2 ran on one real gzip kernel only (WSL2 6.6.87.2: the header's payload offset is the first of 4 candidates, 3 are chance matches, one of them refused by its own gzip header); no xz, zstd, lzma, lz4, lzo or bzip2 kernel yet, so it stays open (R2, R3) | facts-kallsyms §5; facts-tools §1 | `payload::payload_sniff_scan` |
| [ok] | `payload.gzip-header`: [parse] gzip member header and trailer fields (flags, optional parts, ISIZE, CRC-32) parsed without inflating, for `Image.gz` and the IKCONFIG block (M3) | RFC1952 §2.3.1, §8 | `payload::payload_gzip_header` |
| [ok] | `payload.crc32`: [parse] CRC-32 (reflected, 0xedb88320) incremental, used for gzip trailers and uImage checks; known vectors checked (M3) | RFC1952 §8 | `payload::payload_crc32` |
| [ok] | `payload.arm-tail`: [parse] ARM zImage: the inflated size as the little-endian u32 in the last four bytes of the compressed stream; appended DTB detected by the FDT magic (M3) | facts-boot §3; sources.md "Payload rows re-verified" | `payload::payload_arm_tail` |
| [ok] | `payload.decompress-seam`: [parse] A `Decompressor` trait the caller implements and a `Payload` that hands it the exact byte range and expected format; no decompressor ships (owner decision D2) (M3) | PLAN.md boundaries; sources.md "Payload rows re-verified" | `payload::payload_decompress_seam` |
| [ok] | `payload.validate`: [parse] After the caller decompresses, the result is checked as ELF (vmlinux) or as an arm64/RISC-V flat image and reported; a result that is neither is an error naming what was seen (M3) | facts-kallsyms §5; tested with a stored (no-codec) decompressor | `payload::payload_validate` |
| [ok] | `payload.frame.zstd`: [parse] Zstandard frame header (window, dictionary id, content size) without decoding. Anchor exists; run `rfc_errata RFC8878` first (M3) | RFC8878; sources.md "Payload rows re-verified" (errata read: none touch the header) | `payload::payload_frame_zstd` |
| [open] | `payload.frame.others`: [blocked] xz, lzma, bzip2, lz4 and lzo frame or stream headers. Blocked: no specification in any corpus (sources.md, compression collection) (M3) | sources.md | `payload::payload_frame_others` |
| [ok] | `vmlinux.elf`: [parse] An ELF `vmlinux` read with a small in-crate reader (no `elfreader` dependency, D1 stays open for the other rows): program header table bounds-checked against the image, 32 and 64-bit, both byte orders, `PT_LOAD` segments with `p_vaddr` and `p_paddr`, entry, and the link base (the lowest executable `PT_LOAD`, because an x86-64 SMP kernel has a per-CPU segment linked at 0). Sections and the symbol table are `vmlinux.sections` (M4) | gABI 4.eheader, 5.pheader, 5.pheader.segment-permissions; facts-kallsyms �6; sources.md "Banner and ELF notes re-verified" | `vmlinux::vmlinux_elf` |
| [open] | `vmlinux.sections`: [parse] Section headers and `.symtab` of a vmlinux that has them, for the `rebuild.*` and `ksymtab.sections` rows. Not built (M4) | gABI 4.sheader | `vmlinux::vmlinux_sections` |
| [ok] | `vmlinux.notes`: [parse] Notes of every `PT_NOTE` segment as a lazy iterator: name, type, descriptor; the `Linux` build salt (type 0x100), GNU build-id (`GNU`, 3) and Xen PVH entry (18) and relocation (19) decoded; any other note kept raw. Padding is 4 bytes as the kernel writes it, 8 when the segment says `p_align` 8. A segment or note that overruns is one typed error, never a panic. The real 6.6.87.2 `vmlinux` has the salt, a build-id and 14 Xen notes but no PVH notes (built without them), so the Xen decodings are checked on hand-built notes only (M4) | gABI 5.pheader.note-section; elfnote.h, build-salt.h, pvh/head.S, xen elfnote.h, lib/buildid.c at v6.12; sources.md "Banner and ELF notes re-verified" | `vmlinux::vmlinux_notes` |
| [open] | `vmlinux.base`: [heuristic] Link base and virtual-to-physical delta per architecture: x86-64 `__START_KERNEL_map`, default text 0xffffffff81000000; arm64 `KIMAGE_VADDR`; arm `PAGE_OFFSET` plus text offset. Table-driven for the documented cases, and a search (decoded `_text` against the file) for the rest; validated on R3, R5, R7 (M4) | facts-kallsyms §6 | `vmlinux::vmlinux_base` |
| [open] | `kallsyms.token-index`: [heuristic] Find the token index: 256 little or big-endian u16, first value 0, strictly increasing, each step at least 1, last value plus its string length equal to the token table size. Validated on the synthetic images of every layout and on R7 against System.map (M4) | facts-kallsyms §1.2, §1.5 | `kallsyms::kallsyms_token_index` |
| [open] | `kallsyms.token-table`: [heuristic] Find the token table before the index: 256 NUL-separated strings whose offsets match the index; literal-character tokens expand to themselves (M4) | facts-kallsyms §1.2, §1.5 | `kallsyms::kallsyms_token_table` |
| [open] | `kallsyms.names`: [heuristic] Walk the names stream: one-byte or two-byte length prefix (0x7F boundary), `len` token bytes per record, N records ending exactly at the markers; first expanded character is an nm type letter (M4) | facts-kallsyms §1.2, §1.5 | `kallsyms::kallsyms_names` |
| [open] | `kallsyms.markers`: [heuristic] Markers: ceil(N/256) u32, first 0, strictly increasing, each equal to the cumulative stride of 256k records of the walked names; this cross-check is what accepts a candidate (M4) | facts-kallsyms §1.2, §1.5 | `kallsyms::kallsyms_markers` |
| [open] | `kallsyms.num-syms`: [heuristic] Symbol count: u32 (pointer width before v4.20) next to the names; at most 2^24; equal to the number of records walked (M4) | facts-kallsyms §1.1, §1.4 | `kallsyms::kallsyms_num_syms` |
| [open] | `kallsyms.layout-order`: [heuristic] Both table orders handled: v4.6 to v6.3 (addresses, relative_base, num_syms, names, markers, seqs, token tables) and v6.4 onward (num_syms, names, markers, token table, token index, offsets, seqs). The order is a hypothesis tried in turn, not read from a field (M4) | facts-kallsyms §1.1, §1.4 | `kallsyms::kallsyms_layout_order` |
| [open] | `kallsyms.offsets`: [heuristic] Offsets table of N 4-byte entries after the token index; the validity rule depends on the version: non-decreasing from 0 (v6.15 to v6.19), percpu positives then negatives once (v6.4 to v6.14 x86-64 SMP), place-relative where entry address plus value is non-decreasing (v7.0 on) (M4) | facts-kallsyms §1.3, §1.5 | `kallsyms::kallsyms_offsets` |
| [open] | `kallsyms.addresses`: [heuristic] Pointer-width absolute address table (before v4.6, or CONFIG off up to v6.10): non-decreasing, inside the kernel range, decoded `_text` inside the PT_LOAD span (M4) | facts-kallsyms §1.4, §1.5 | `kallsyms::kallsyms_addresses` |
| [open] | `kallsyms.relative-base`: [heuristic] relative_base (v4.6 to v6.19): pointer-width value that equals the decoded address of symbol 0; absent from v7.0 (M4) | facts-kallsyms §1.3, §1.5 | `kallsyms::kallsyms_relative_base` |
| [open] | `kallsyms.seqs-of-names`: [heuristic] seqs_of_names (v6.2 on): 3N bytes, 24-bit big-endian values forming a permutation of 0..N-1 whose expansion is name-sorted; used as a confirming check, never required (M4) | facts-kallsyms §1.2, §1.5 | `kallsyms::kallsyms_seqs_of_names` |
| [open] | `kallsyms.decode`: [parse] Given located tables, decode every symbol (type letter, name, address) lazily and without allocating the whole list; absolute versus relative decoding per version (M4) | facts-kallsyms §1.2, §1.3 | `kallsyms::kallsyms_decode` |
| [open] | `kallsyms.endian-width`: [heuristic] Endianness and pointer width inferred by trying both on the token index and the offsets, with the e_machine when an ELF is present; reported with the evidence (M4) | facts-tools §1, §5 | `kallsyms::kallsyms_endian_width` |
| [open] | `kallsyms.base-address`: [heuristic] Base address recovered for a raw image: the decoded `_text` or first text symbol against the file offsets, low bits clear; the result lists its evidence and can be overridden by the caller (M4) | facts-tools §1; facts-kallsyms §6 | `kallsyms::kallsyms_base_address` |
| [open] | `kallsyms.synthetic`: [parse] An independent test-only emitter writes the tables in each layout variant from the descriptions in facts-kallsyms (never from the search code) and the search must find them exactly; this proves agreement with the description, not with real kernels (M4) | facts-kallsyms §1 | `kallsyms::kallsyms_synthetic` |
| [open] | `kallsyms.negative`: [parse] Random bytes, an image with no kallsyms, a truncated table and a corrupted marker return a typed 'not found' or a partial result with the reason; never a wrong table silently (M4) | AGENTS.md invariants | `kallsyms::kallsyms_negative` |
| [open] | `kallsyms.hostile`: [parse] Candidate counts, lengths and offsets are checked against the image and a cap before any loop or allocation; the search is bounded in time by image size (M4) | AGENTS.md invariants | `kallsyms::kallsyms_hostile` |
| [open] | `kallsyms.system-map`: [real input] Validation against ground truth: for each kernel in R7 the recovered (type, name, address) set equals the System.map set (documented exclusions only), with the same symbol count, for every layout generation in the roadmap's version table (M4) | facts-kallsyms §1.4; inputs R7 | `kallsyms::kallsyms_system_map` |
| [ok] | `ksymtab.strings`: [heuristic] Locate `__ksymtab_strings`: a dense run of NUL-separated identifiers; probes with known exported names (`printk`, `kfree`, `init_uts_ns`). Three-way: the synthetic emitter (`tests/common/ksymtab.rs`), negative controls (`ksymtab_negative`) and real kernels 7.3.7 x86-64 and 6.18 i386: the search over the whole file reports exactly one candidate, at the start of the section headers' `__ksymtab_strings` (`ksymtab_real_sections`). Probes match a name's tail, because the linker merges `kfree` into a longer name. A candidate, not a finding (M5) | facts-kallsyms §2.3, §2.6 | `ksymtab::ksymtab_strings` |
| [open] | `ksymtab.layout`: [heuristic] Entry layout hypotheses tried in turn: prel32 3 x s32 (v5.4 on), prel32 2 x s32 (v4.19 to v5.3), absolute 3 words (v5.4 on), absolute 2 words; stride constant; the arch hint from e_machine (prel32 on x86 and arm64 only). Built: all four hypotheses, each found on synthetic images. Only the 12-byte prel32 form has run on a real kernel (7.3.7 x86-64, 6.18 i386); 8-byte prel32 (v4.19 to v5.3) and the absolute forms (R7) have not, so the row stays open (M5) | facts-kallsyms §2.2, §2.5 | `ksymtab::ksymtab_layout` |
| [ok] | `ksymtab.resolve`: [parse] Resolve an entry: value is the field address plus the s32, name likewise, namespace 0 or an empty string; absolute entries read as pointers (link-time values in a raw vmlinux). On the real 7.3.7 kernel all 10339 values equal a `System.map` address of the same name (`ksymtab_real`) (M5) | facts-kallsyms §2.2 | `ksymtab::ksymtab_resolve` |
| [ok] | `ksymtab.sort`: [heuristic] Confirm a candidate by the name order: the linker script sorts entries by name, so the names along the table are non-decreasing in byte order (the kernel relies on this to bsearch). Three-way: the synthetic emitter (`tests/common/ksymtab.rs`), negative controls (`ksymtab_negative`) and real kernels 7.3.7 x86-64 and 6.18 i386: every table the section headers name is in byte order and the search run ends exactly at its end. SORT is unchanged since v4.5. A break in the order with 8 or more sorted entries after it reads as a second table (M5) | facts-kallsyms §2.3, §2.6 | `ksymtab::ksymtab_sort` |
| [open] | `ksymtab.kcrctab`: [heuristic] kcrctab as a parallel array of 4-byte values with the same count; before v6.5 the entry is an absolute symbol's value and powerpc uses place-relative values; from v6.5 the literal CRC. Built: literal and powerpc place-relative forms, placed by the gap between the last entry and the first string. On the real 7.3.7 kernel the array starts at `__start___kcrctab`, and the 6.18 i386 kernel is correctly reported as having none; no `Module.symvers` is to hand, so no CRC value is validated and the row stays open (M5) | facts-kallsyms §2.4, §2.6 | `ksymtab::ksymtab_kcrctab` |
| [ok] | `ksymtab.gpl-split`: [heuristic] Separate `__ksymtab` from `__ksymtab_gpl` when stripped (two sorted runs back to back); from section names when section headers exist. Three-way: the synthetic emitter (`tests/common/ksymtab.rs`), negative controls (`ksymtab_negative`) and real kernels 7.3.7 x86-64 and 6.18 i386: on 6.18 the two runs are exactly the section headers' `__ksymtab` (5170) and `__ksymtab_gpl` (6751). The v7.1 flag bytes are `ksymtab.kflagstab` (M5) | facts-kallsyms §2.3 | `ksymtab::ksymtab_gpl_split` |
| [open] | `ksymtab.kflagstab`: [heuristic] v7.1 on: one `__kflagstab` byte per entry, `KSYM_FLAG_GPL_ONLY` = bit 0, in place of `__ksymtab_gpl`. Built; on the real 7.3.7 kernel the array is at `__start___kflagstab`, and GPL-ness agrees with the section split of a 6.18 kernel for 8092 of 8094 common names (corroboration between two builds, not ground truth). The bits need a `Module.symvers` to be validated (M5) | facts-kallsyms section 2.3; sources.md "ksymtab re-verified" | `ksymtab::ksymtab_kflagstab` |
| [ok] | `ksymtab.sections`: [parse] When section headers exist, find the tables by section name and the `__start_`/`__stop_` symbols; the stripped path is the heuristic rows above. Section names are read on both real kernels; the `__start_`/`__stop_` symbol path is checked on synthetic images only (both real files are stripped of `.symtab`) (M5) | facts-kallsyms §2.3 | `ksymtab::ksymtab_sections` |
| [ok] | `ksymtab.synthetic`: [parse] Independent test emitter for every layout and CRC variant; the search must recover names, values and CRCs exactly. 32 and 64-bit, both byte orders, four entry layouts, three CRC forms, one table, two tables and flag bytes (M5) | facts-kallsyms §2 | `ksymtab::ksymtab_synthetic` |
| [open] | `ksymtab.real`: [real input] For R1 and R7 the recovered exports (name, address, crc, gpl flag, namespace) equal the kernel build's Module.symvers for vmlinux symbols. Names and entry addresses (10339 of each, equal to the `__ksymtab_*` symbols), values and table starts pass against the `System.map` of Alpine 7.3.7 x86-64. CRCs, GPL flags and namespaces need that build's `Module.symvers`, which is not to hand, so the row stays open (M5) | facts-kallsyms §2; inputs R1, R7 | `ksymtab::ksymtab_real` |
| [ok] | `meta.banner-find`: [heuristic] Find `Linux version ` followed by a dotted release and ` (` in an image: printable ASCII to a newline within 1024 bytes and the whole documented shape. `find_banners` yields every hit in file order; `find_banner` prefers the first with a build number and a timestamp, because a real kernel links a placeholder banner (`# SMP PREEMPT_DYNAMIC `, empty `UTS_VERSION`) before the final one. Three-way validation: the synthetic emitter in `tests/meta.rs` with the placeholder, the proc-format string and noise; a real kernel (the WSL2 6.6.87.2 `vmlinux`, inflated outside the repository, banner equal to the bzImage header string, ignored test `meta_banner_real`; one kernel, the format has one generation); negative controls for noise, truncation, a corrupted prefix, no dot, a control byte, a broken shape and the length cap (M6) | facts-kallsyms �3; sources.md "Banner and ELF notes re-verified" | `meta::meta_banner_find` |
| [ok] | `meta.banner-parse`: [parse] Split the banner into release, user, host, compiler string (and compiler and linker at its last `, `), UTS version, build number, SMP and PREEMPT flags (`PREEMPT`, `PREEMPT_DYNAMIC`, `PREEMPT_RT`) and the text after them (the build timestamp); parts that do not match are `None` and the text from there is `unparsed` (M6) | facts-kallsyms �3; sources.md "Banner and ELF notes re-verified" | `meta::meta_banner_parse` |
| [ok] | `meta.uts-ns`: [heuristic] `init_uts_ns` as six zero-filled 65-byte fields (sysname `Linux`, nodename, release, version from `#`, machine, domainname `(none)`), used to cross-check the banner and to read the machine string; `find_uts_name` takes the last copy with a build number (Alpine holds two identical complete copies and the later is the symbol). Three-way validation: the synthetic emitter with the placeholder; real kernels (Alpine 7.3.7 at the `init_uts_ns` address of its `System.map`, Tiny Core 6.18.35 and WSL2 6.6.87.2 against their `bzImage` version strings, ignored test `meta_uts_ns_real`); negative controls for noise, truncation, each shape rule and repeated `Linux` strings (M6) | facts-kallsyms §3; sources.md "`init_uts_ns`, IKCONFIG and the version strings" | `meta::meta_uts_ns` |
| [ok] | `meta.ikconfig`: [heuristic] IKCFG_ST, a gzip header, the stream and IKCFG_ED: the byte range of the embedded config, bounded; the text is inflated by the caller and checked against the gzip trailer and the `.config` heading. Three-way validation: the synthetic emitter; a real kernel (the WSL2 6.6.87.2 `vmlinux`, all 6531 `CONFIG` lines equal to the config-wsl Microsoft publishes at that tag, ignored test `meta_ikconfig_real`; one layout: v4.19 and v5.4 to v7.3 emit the same bytes); negative controls for noise, truncation, the cap, a damaged trailer and the Alpine and Tiny Core images without it (Alpine ships CONFIG_IKCONFIG=m, ignored test `meta_ik_absent_real`) (M6) | facts-kallsyms §4; sources.md "`init_uts_ns`, IKCONFIG and the version strings" | `meta::meta_ikconfig` |
| [open] | `meta.ikheaders`: [heuristic] Locate the kheaders xz archive by its signature and footer (no text markers); range only. Built as `find_xz_streams` (header and footer CRC-32, index records adding up to the stream; every complete stream is a candidate, capped). The synthetic check uses streams written by XZ Utils 5.8.3 and the negative controls pass, but no real image with CONFIG_IKHEADERS=y has been read (the WSL2 kernel has it as a module, Alpine has it off), so it stays open; ignored test `meta_ikheaders_real` waits for one (M6) | facts-kallsyms §4; sources.md "`init_uts_ns`, IKCONFIG and the version strings" | `meta::meta_ikheaders` |
| [ok] | `meta.version-agree`: [parse] The x86 kernel_version string, the banner, `init_uts_ns` and the UKI `.uname` agree, or `version_agreement` records pair by pair which disagree (a value of its own, not a field of `Report`, because the banner needs an inflated vmlinux). Header, banner and `init_uts_ns` agree on the Alpine, Tiny Core and WSL2 kernels (`meta_uts_ns_real`); `.uname` is checked only on built input, no real UKI having been read (M6) | facts-boot §1i, §9; sources.md "`init_uts_ns`, IKCONFIG and the version strings" | `meta::meta_version_agree` |
| [open] | `rebuild.model`: [parse] A plain model of the ELF to emit: machine, class, byte order, entry, load segments from the link base, one text/data section split, a symbol list with nm-letter to symbol type and binding mapping. No I/O. In scope only if owner decision D3 says so (M6) | facts-tools §1; gABI 4.eheader, 4.sheader | `rebuild::rebuild_model` |
| [open] | `rebuild.write`: [parse] Serialise the model to a `Vec<u8>` ELF with `.symtab`, `.strtab`, `.shstrtab`; the output is re-read by `elfreader` in the tests and every symbol round-trips (M6) | gABI 4, 5 | `rebuild::rebuild_write` |
| [open] | `rebuild.from-kallsyms`: [heuristic] End to end: stripped image to ELF with recovered symbols; the output symbol set equals System.map (R7) and the entry and base agree with the original vmlinux headers where one exists (M6) | facts-tools §1; inputs R7 | `rebuild::rebuild_from_kallsyms` |
| [ok] | `arm64.header`: [parse] Full arm64 header: code words, text_offset, image_size, flags (endianness, page size, placement), magic, PE offset; the legacy rule for image_size 0 (text_offset 0x80000) (M7) | facts-boot §2 | `arm64::arm64_header` |
| [open] | `arm64.pe`: [parse] arm64 Image that is also a PE (res5 is the PE header offset): section table and entry via the pekit seam (M7) | facts-boot §2, §6 | `arm64::arm64_pe` |
| [ok] | `riscv.header`: [parse] RISC-V header version 0.2: version word, text_offset, image_size, flags, magic2, PE offset (M7) | facts-boot §4 | `arm64::riscv_header` |
| [open] | `loongarch.header`: [blocked] LoongArch header. Blocked: the document and the header source disagree (sources.md); read at a pinned tag first (M7) | facts-boot §5 | `arm64::loongarch_header` |
| [open] | `arm.zimage.header`: [parse] zImage words: branch, magic, start, end, endian word, marker, extension table offset; ARM `MZ` variant with e_lfanew at 0x3C. The words are read by `ArmZImage` (row `arm.zimage.magic`); the `MZ` variant and the era class file(1) reports stay open: `efi-header.S` was rate limited when read (M7) | facts-boot §3 | `arm64::arm_zimage_header` |
| [ok] | `arm.zimage.magic`: [parse] The magic 0x016f2818 at 0x24, confirmed in the kernel tree (`vmlinux.lds.S` v6.12, `_magic_sig`), byte-swapped in a BE8 build, which gives the image's byte order; the words `start`, `end`, `0x04030201`, `0x45454545` and the table offset follow at 0x28 to 0x38 as `head.S` v6.12 orders them. The offset 0x24 is counted from `head.S` (eight nops fill 32 bytes, then the branch) and agrees with U-Boot and file(1) (M7) | facts-boot �3; sources.md (M7 re-verification) | `arm64::arm_zimage_magic` |
| [open] | `arm.zimage.table`: [blocked] The extension table at `table_offset` (the linker script lists a length, `0x5a534c4b`, the piggy size address, bss size, `TEXT_OFFSET` and `MALLOC_SIZE`, then 0): no text read says what each entry means. Not parsed (M7) | sources.md (M7 re-verification) | `arm64::arm_zimage_table` |
| [ok] | `uimage.header`: [parse] Header fields, name, and header CRC (checked with the header CRC field zeroed) using `payload.crc32`; data CRC over the payload range (M7) | facts-boot §7; sources.md "uImage re-verified"; RFC1952 §8 | `uimage::uimage_header` |
| [ok] | `uimage.codes`: [parse] os, arch, type and compression code tables as data; unknown codes surfaced as numbers (the table is append-only upstream) (M7) | facts-boot §7; sources.md "uImage re-verified" | `uimage::uimage_codes` |
| [open] | `uimage.multi`: [blocked] IH_TYPE_MULTI payload layout. Blocked: no page read describes it (M7) | facts-boot §7; sources.md | `arm64::uimage_multi` |
| [ok] | `fdt.header`: [parse] FDT header: magic, totalsize, offsets, version 17 with last_comp_version 16, sizes; all blocks bounds-checked (M7) | facts-boot §8a | `arm64::fdt_header` |
| [ok] | `fdt.walk`: [parse] Structure-block walk: nodes, properties, nop and end tokens, name and string lookups, with depth and size caps (M7) | facts-boot §8a | `arm64::fdt_walk` |
| [ok] | `fit.configs`: [parse] FIT top level: `images`, `configurations`, the default and `kernel` property of a configuration; which node is the kernel (M7) | facts-boot §8b | `arm64::fit_configs` |
| [ok] | `fit.image`: [parse] A FIT image node: type, os, arch, compression, load, entry, data or external position and size, and the declared hash algorithms (M7) | facts-boot §8b | `arm64::fit_image` |
| [open] | `fit.hash`: [parse] Check a FIT image's hash node when the algorithm is crc32, sha1 or sha256; others reported as unsupported. Uses the caller's digest trait or own CRC-32 (M7) | facts-boot §8b; fips180-4§6 | `arm64::fit_hash` |
| [ok] | `uki.detect`: [parse] A PE with a section named exactly `.linux` is a UKI (`Uki::parse`, `is_uki`, `Kind::Uki` in `identify`); a PE without it is not (an addon, any other EFI application); a UKI whose named sections lie outside the file is still `Kind::Uki` with the reason in `issue`. The section table is read through the in-crate `PeImage` (no `pekit` dependency; D1 stays open for the other PE rows) (M8) | facts-boot �9; UAPI.5 "UKI Components"; re-verified in `docs/sources.md` | `uki::uki_detect` |
| [ok] | `uki.sections`: [parse] Enumerate the known sections (`.linux`, `.osrel`, `.cmdline`, `.initrd`, `.ucode`, `.splash`, `.dtb`, `.dtbauto`, `.efifw`, `.hwids`, `.uname`, `.sbat`, `.pcrsig`, `.pcrpkey`, `.profile`) with byte ranges (the smaller of `SizeOfRawData` and `VirtualSize`, as the stub reads them) and counts; unknown names kept. UAPI.5 and `systemd-stub(7)` disagree on which names may repeat (`.efifw` vs `.hwids`), so `SectionKind::repeatable` is true for all three and a reader counts occurrences (M8) | facts-boot �9; UAPI.5; systemd-stub(7) and `pe.c` v258; re-verified in `docs/sources.md` | `uki::uki_sections` |
| [ok] | `uki.text-sections`: [parse] `.osrel` (and `.profile`) as os-release assignments with the later assignment winning and shell-style quoting, `.cmdline`, `.uname` and `.sbat` returned as bytes plus a decoded view (trailing NULs trimmed, UTF-8 check, SBAT lines and comma fields) (M8) | facts-boot �9; os-release(5) v258; re-verified in `docs/sources.md` | `uki::uki_text_sections` |
| [open] | `uki.recurse`: [parse] The inner `.linux` identified through `ident.kind` (bzImage, arm64 Image) and its version compared with `.uname`. Built and tested (`Profile::inner`, `Profile::uname_check`), left open because the comparison rests on the content of the x86 `kernel_version` string, which `boot.rst` calls only "human-readable"; it needs the real UKI of input R4 (`uki.real`) to show the string begins with `uname -r`. Whether `.linux` is a PE image or a bare bzImage is not stated by UAPI.5 either (M8) | facts-boot �9; boot.rst `kernel_version` | `uki::uki_recurse` |
| [ok] | `uki.profiles`: [parse] Profiles: sections before the first `.profile` are the base, each `.profile` starts a numbered profile (a UKI with none has the single profile @0), the selected profile's section replaces every base section of the same name, `.profile` ID and TITLE; `@N` selection as `stub.c` parses it (decimal digits fitting `u32`, then one space or the end) (M8) | facts-boot �9; UAPI.5 "Multi-Profile UKIs"; systemd-stub(7) and `stub.c`, `pe.c` v258; re-verified in `docs/sources.md` | `uki::uki_profiles` |
| [ok] | `uki.addons`: [parse] A PE addon is a PE with no `.linux` and at least one of `.cmdline`, `.dtb`, `.dtbauto`, `.ucode`, `.initrd`; its sections and machine are enumerated, the `.uname` exact-match rule against a UKI is checked, and a file name is an addon name when it ends in `.addon.efi` (case-insensitive, as `stub.c`). Ordering and applying addons is the caller's (M8) | facts-boot �9; UAPI.5 "PE Addons"; systemd-stub(7) and `stub.c` v258; re-verified in `docs/sources.md` | `uki::uki_addons` |
| [ok] | `uki.bls`: [parse] Fields a Boot Loader Specification type #2 entry derives from a UKI (`PRETTY_NAME` of `.osrel` as title, `VERSION_ID` as version, `.cmdline` as options), for the selected profile; bootkit consumes this (M8) | UAPI.1 "Type #2 EFI Unified Kernel Images"; re-verified in `docs/sources.md` | `uki::uki_bls` |
| [open] | `uki.real`: [real input] On a real UKI (R4) every section range matches `objdump`/`ukify inspect` output and the inner kernel is identified (M8) | input R4 | `uki::uki_real` |
| [ok] | `cli.identify-json`: [parse] `vmlinuxkit FILE...` prints one JSON object per file with kind, architecture, bits, byte order, the x86, arm64, ELF and EFI-stub headers, the payload range and format, and `issue`; absent facts are `null` (M1) | facts-tools §6 (file(1) fields); PLAN.md | `cli::cli_identify_json` |
| [ok] | `cli.text`: [parse] `--text` prints the same facts as short human-readable lines, omitting what the image does not say (M1) | facts-tools §6 | `cli::cli_text` |
| [ok] | `cli.args`: [parse] Hand-rolled argument parsing with no dependency: `--json`, `--text`, `--`, `-h`, `-V`, file names; an unknown option is an error with usage (M1) | AGENTS.md invariants | `cli::cli_args` |
| [ok] | `cli.exit-codes`: [parse] Exit 0 when every file is identified, 1 when some file is not a known kernel image, 2 when a file cannot be read or the arguments are wrong; a failing file does not stop the others (M1) | AGENTS.md invariants | `cli::cli_exit_codes` |
| [ok] | `cli.hostile`: [parse] Empty, truncated, directory and garbage inputs never panic; files over 256 MiB are refused, which bounds memory; output is one object or a few lines per file (M1) | AGENTS.md invariants | `cli::cli_hostile` |
| [open] | `cli.recovery-report`: [heuristic] Later: kallsyms and `__ksymtab`/`__kcrctab` recovery reports as JSON and text, read-only. Waits on the M4 and M5 rows (M4) | facts-kallsyms §1, §2 | `cli::cli_recovery_report` |
| [open] | `cli.heuristic-flag`: [heuristic] Later: every recovered table in the output carries `method` (`header` or `heuristic`) and its evidence (which cross-checks passed), so a search result is never presented as a parsed field (M4) | ROADMAP, How a heuristic is validated | `cli::cli_heuristic_flag` |

## What can be built next, and what cannot

- **Text only, buildable now (hand-built images from the recorded layouts):** `ident.kind`, `ident.report`, `ident.x86`,
  `ident.arm64`, `ident.riscv`, `ident.uimage`, `ident.fdt-fit`, `ident.wrapper`, `ident.hostile`, `x86.hdr.*`,
  `x86.kernel-info`, `x86.hostile`, `payload.locate`, `payload.sniff`, `payload.gzip-header`, `payload.crc32`,
  `payload.arm-tail`, `payload.decompress-seam`, `payload.frame.zstd`, `uimage.header`, `uimage.codes`, `fdt.*`,
  `fit.configs`, `fit.image`, `arm64.header`, `riscv.header`, `meta.banner-parse`, `uki.sections`, `uki.text-sections`,
  and the synthetic-emitter and negative-control rows of M4 and M5. Re-check a value against its page first
  (`docs/facts-boot.md` is "as extracted").
- **Needs an owner decision first:** `arm64.pe`, `vmlinux.elf` and `uki.*` (D1), `rebuild.*` (D3).
- **Blocked on a source:** `ident.zboot`, `ident.other-arch`, `payload.frame.others`, `loongarch.header`,
  `arm.zimage.magic`, `uimage.multi` (see "Not read yet" in `docs/sources.md`).
- **Needs a real kernel to close:** `ident.real`, `x86.real`, `kallsyms.system-map`, `ksymtab.real`, `uki.real`, and the
  real-input step of every `[heuristic]` row.


## The command-line tool

`vmlinuxkit` (crate `vmlinuxkit-cli`, in `cli/`) turns the library into a tool: a `file(1)` for kernel images, and later
the vmlinux-to-elf-like recovery reports. Read-only by design: it never writes, extracts, decompresses, boots or
executes anything. No dependency of any kind, argument parsing included; the library stays `no_std`, only the binary
uses `std`.

**What exists (rows `cli.*` marked `[ok]`).**

- `vmlinuxkit [--json|--text] [--] FILE...`; `-h`, `-V`. JSON (default) is one object per file per line with the fields
  `file`, `kind`, `arch`, `bits`, `endian`, `x86`, `arm64`, `elf`, `efi_stub`, `payload`, `issue`; absent facts are `null`,
  and a header that was cut short keeps what was read and says why in `issue`. `--text` prints short lines.
- Exit status 0 when every file is identified, 1 when some file is not a known kernel image, 2 on a read or usage error.
- Hostile input: empty, truncated, directory and garbage inputs do not panic; a file over 256 MiB is refused, so memory
  is bounded by that cap plus the small report.

**What is left, in order.**

1. Load address and entry per kind in the output (x86 `code32_start`, arm64 effective text offset are in the library;
   ELF entry is printed) and the version banner of a `vmlinux` (`meta.banner-find`, M6).
2. RISC-V, FDT and uImage blocks, the x86 loader, EFI handover and `kernel_info`, the PE section names, and for an ELF `vmlinux` its link base, load segments, notes and banner are now in the output (the blocks the first slice did not have appear only when the image has them, so the first-slice output is unchanged). ARM zImage, FIT and UKI kinds as their library rows land (M7, M8).
3. Recovery reports (`cli.recovery-report`, M4, M5): kallsyms symbol count, token table, offsets layout, base address;
   `__ksymtab`/`__kcrctab` counts and layout; as JSON and a text view, still read-only (no ELF writing in the MVP).
4. `cli.heuristic-flag` (open; the banner block already carries `"method":"heuristic"`): every recovered table carries `method` (`header` for a documented field, `heuristic` for a search)
   and its evidence (which cross-checks passed), so a search result is never presented as a parsed field. The
   heuristic rows (`[heuristic]` in the table) are exactly the ones that will be flagged.
5. A decompressor seam on the command line is not planned (D2): the tool reports the payload range and format and leaves
   decompression to the caller's tools.

## Boundaries restated

ELF reading is `elfreader` and PE reading and the Authenticode digest are `pekit`; this crate interprets what is inside.
No decompressor, no I/O, no unsafe, no third-party dependency. It never boots, emulates or executes a kernel. The
public tools (vmlinux-to-elf, GPL-3.0; file(1)) were studied from their public documentation and the kernel source's own
description of its structures; nothing is copied or wrapped, and no source of vmlinux-to-elf was read.
