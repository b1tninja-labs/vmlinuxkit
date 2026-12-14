//! `__ksymtab`, the exported symbols of a `vmlinux`: the `ksymtab.*` rows of `ROADMAP.md`.
//!
//! Two ways in. [`Ksymtab::from_sections`] reads an ELF that still has section headers. [`Ksymtab::search`] is a
//! search over the loaded bytes for a stripped image: runs of entries whose fields resolve to a value inside the
//! loaded image and to a C identifier, with the names in non-decreasing byte order. The longest run over every
//! entry layout wins, with the runs that touch it. A search result is evidence, not a parsed field:
//! [`Ksymtab::method`] says which way was used.
//!
//! The layouts are the facts of `docs/facts-kallsyms.md` section 2, re-read at pinned tags in `docs/sources.md`,
//! "ksymtab re-verified". In short: two or three fields, each a place-relative `s32` (x86 and arm64) or a pointer;
//! a CRC word per entry in `__kcrctab`; `__ksymtab_gpl` beside `__ksymtab` up to v7.0; from v7.1 one table and a
//! flag byte per entry in `__kflagstab`. Nothing here allocates.

use crate::Error;
use crate::Vmlinux;
use crate::bytes::{Endian, u16_e, u32_e, u64_e};

/// The fewest consecutive entries the search accepts as a table.
pub const MIN_RUN: usize = 8;
/// The most entries read from one table.
pub const MAX_EXPORTS: usize = 1 << 20;
/// The longest name or namespace read, terminator included (`KSYM_NAME_LEN`, 512 from v6.1).
const MAX_NAME: usize = 512;
/// The most `PT_LOAD` segments an image may have.
const MAX_LOADS: usize = 16;
/// The most runs remembered for one layout; the shortest is dropped first.
const MAX_RUNS: usize = 32;
/// The most tables reported: `__ksymtab` and `__ksymtab_gpl`, plus room to see that there are more.
const MAX_TABLES: usize = 4;
/// Alignment slack allowed between the tables, the CRCs, the flags and the strings.
const SLACK: usize = 16;
/// The fewest strings a run needs to be reported by [`find_ksym_strings`].
const MIN_STRINGS: usize = 32;

const EM_386: u16 = 3;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// One loaded range of the image.
#[derive(Debug, Clone, Copy, Default)]
struct Load {
    vaddr: u64,
    offset: usize,
    filesz: usize,
    memsz: u64,
}

/// The bytes of a kernel image and where they are linked.
#[derive(Debug, Clone, Copy)]
pub struct KsymImage<'a> {
    data: &'a [u8],
    loads: [Load; MAX_LOADS],
    count: usize,
    wide: bool,
    endian: Endian,
    machine: Option<u16>,
}

impl<'a> KsymImage<'a> {
    /// The loadable segments of an ELF `vmlinux`; `d` is the image `vm` was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] for more than 16 `PT_LOAD` segments, [`Error::OutOfRange`] when a segment's bytes are not
    /// inside `d`, [`Error::Missing`] when nothing is loaded.
    pub fn from_vmlinux(d: &'a [u8], vm: &Vmlinux<'_>) -> Result<Self, Error> {
        let mut loads = [Load::default(); MAX_LOADS];
        let mut count = 0;
        for s in vm.load_segments() {
            let slot = loads.get_mut(count).ok_or(Error::Limit)?;
            let offset = usize::try_from(s.offset).map_err(|_| Error::OutOfRange)?;
            let filesz = usize::try_from(s.filesz).map_err(|_| Error::OutOfRange)?;
            if offset.checked_add(filesz).is_none_or(|end| end > d.len()) {
                return Err(Error::OutOfRange);
            }
            *slot = Load {
                vaddr: s.vaddr,
                offset,
                filesz,
                memsz: s.memsz.max(s.filesz),
            };
            count += 1;
        }
        if count == 0 {
            return Err(Error::Missing);
        }
        Ok(Self {
            data: d,
            loads,
            count,
            wide: vm.header().bits == 64,
            endian: vm.header().endian,
            machine: Some(vm.header().machine),
        })
    }

    /// A raw image loaded at `base`, occupying `mem_size` bytes of memory (at least `d.len()`; the arm64 `Image`
    /// header's `image_size`, so that values in `.bss` are accepted). Place-relative tables do not depend on `base`;
    /// absolute ones do. `bits` is 32 or 64; `machine` is an ELF `e_machine` hint.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] when `bits` is neither 32 nor 64.
    pub fn flat(
        d: &'a [u8],
        base: u64,
        mem_size: u64,
        bits: u8,
        endian: Endian,
        machine: Option<u16>,
    ) -> Result<Self, Error> {
        if bits != 32 && bits != 64 {
            return Err(Error::Unsupported);
        }
        let mut loads = [Load::default(); MAX_LOADS];
        loads[0] = Load {
            vaddr: base,
            offset: 0,
            filesz: d.len(),
            memsz: mem_size.max(d.len() as u64),
        };
        Ok(Self {
            data: d,
            loads,
            count: 1,
            wide: bits == 64,
            endian,
            machine,
        })
    }

    fn loads(&self) -> &[Load] {
        &self.loads[..self.count]
    }

    const fn mask(&self) -> u64 {
        if self.wide { u64::MAX } else { u32::MAX as u64 }
    }

    /// The file offset of a loaded address that has bytes in the file.
    fn offset_of(&self, vaddr: u64) -> Option<usize> {
        self.loads().iter().find_map(|l| {
            let at = usize::try_from(vaddr.checked_sub(l.vaddr)?).ok()?;
            (at < l.filesz).then(|| l.offset + at)
        })
    }

    /// The address of a file offset inside a loaded segment.
    fn vaddr_of(&self, offset: usize) -> Option<u64> {
        self.loads().iter().find_map(|l| {
            let at = offset.checked_sub(l.offset)?;
            (at < l.filesz).then(|| l.vaddr.wrapping_add(at as u64) & self.mask())
        })
    }

    /// Whether an address lies in the memory image, `.bss` included.
    fn is_loaded(&self, vaddr: u64) -> bool {
        self.loads()
            .iter()
            .any(|l| vaddr.checked_sub(l.vaddr).is_some_and(|at| at < l.memsz))
    }

    fn word32(&self, offset: usize) -> Option<u32> {
        u32_e(self.data, offset, self.endian).ok()
    }

    fn pointer(&self, offset: usize) -> Option<u64> {
        if self.wide {
            u64_e(self.data, offset, self.endian).ok()
        } else {
            self.word32(offset).map(u64::from)
        }
    }

    /// The NUL-terminated string at `offset`, at most `MAX_NAME - 1` bytes.
    fn c_string(&self, offset: usize) -> Option<&'a [u8]> {
        let rest = self.data.get(offset..)?;
        let head = &rest[..rest.len().min(MAX_NAME)];
        let end = head.iter().position(|&b| b == 0)?;
        Some(&head[..end])
    }

    fn identifier(&self, offset: usize) -> Option<&'a [u8]> {
        // Cheap rejection before the terminator is searched for.
        let first = *self.data.get(offset)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let s = self.c_string(offset)?;
        s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
            .then_some(s)
    }

    /// A namespace is printable and may be empty (`EXPORT_SYMBOL_FOR_MODULES` writes `module:a,b`).
    fn namespace(&self, offset: usize) -> Option<&'a [u8]> {
        let s = self.c_string(offset)?;
        s.iter().all(|&b| (0x20..0x7f).contains(&b)).then_some(s)
    }
}

/// A place-relative `s32` as the amount to add, with wrapping, to the address it sits at.
fn sign_extend(word: u32) -> u64 {
    let v = i64::from(i32::from_ne_bytes(word.to_ne_bytes()));
    u64::from_ne_bytes(v.to_ne_bytes())
}

/// The shape of one `struct kernel_symbol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryLayout {
    /// Value, name and namespace as place-relative `s32` (x86 and arm64, v5.4 on): 12 bytes.
    Prel32Namespace,
    /// Value and name as place-relative `s32` (x86 and arm64, v4.19 to v5.3): 8 bytes.
    Prel32,
    /// Value, name and namespace as pointers (v5.4 on): 24 or 12 bytes.
    AbsoluteNamespace,
    /// Value and name as pointers: 16 or 8 bytes.
    Absolute,
}

impl EntryLayout {
    const ALL: [Self; 4] = [
        Self::Prel32Namespace,
        Self::Prel32,
        Self::AbsoluteNamespace,
        Self::Absolute,
    ];

    const fn fields(self) -> usize {
        match self {
            Self::Prel32Namespace | Self::AbsoluteNamespace => 3,
            Self::Prel32 | Self::Absolute => 2,
        }
    }

    const fn is_relative(self) -> bool {
        matches!(self, Self::Prel32Namespace | Self::Prel32)
    }

    /// The size of one entry in an image of `bits` (32 or 64).
    #[must_use]
    pub const fn size(self, bits: u8) -> usize {
        let field = if !self.is_relative() && bits == 64 {
            8
        } else {
            4
        };
        self.fields() * field
    }

    const fn alignment(self, wide: bool) -> u64 {
        if !self.is_relative() && wide { 8 } else { 4 }
    }

    /// Only x86 and arm64 select `HAVE_ARCH_PREL32_RELOCATIONS`; an image with no machine hint tries all.
    const fn possible_on(self, machine: Option<u16>) -> bool {
        !self.is_relative() || matches!(machine, None | Some(EM_386 | EM_X86_64 | EM_AARCH64))
    }
}

/// A resolved entry.
#[derive(Debug, Clone, Copy)]
struct Raw<'a> {
    value: u64,
    name: &'a [u8],
    name_offset: usize,
    namespace: Option<&'a [u8]>,
    namespace_offset: Option<usize>,
}

/// Reads and resolves the entry at file offset `at`, or `None` when any field does not fit the layout.
fn entry<'a>(img: &KsymImage<'a>, layout: EntryLayout, at: usize) -> Option<Raw<'a>> {
    let step = layout.size(if img.wide { 64 } else { 32 }) / layout.fields();
    // (stored word is zero, target address) of field `i`.
    let field = |i: usize| -> Option<(bool, u64)> {
        let off = at.checked_add(i * step)?;
        if layout.is_relative() {
            let raw = img.word32(off)?;
            let delta = sign_extend(raw);
            Some((
                raw == 0,
                img.vaddr_of(off)?.wrapping_add(delta) & img.mask(),
            ))
        } else {
            let p = img.pointer(off)?;
            Some((p == 0, p))
        }
    };
    let (value_zero, value) = field(0)?;
    if value_zero || !img.is_loaded(value) {
        return None;
    }
    let (name_zero, name_at) = field(1)?;
    if name_zero {
        return None;
    }
    let name_offset = img.offset_of(name_at)?;
    let name = img.identifier(name_offset)?;
    let mut namespace = None;
    let mut namespace_offset = None;
    if layout.fields() == 3 {
        let (ns_zero, ns_at) = field(2)?;
        if !ns_zero {
            let off = img.offset_of(ns_at)?;
            let s = img.namespace(off)?;
            namespace_offset = Some(off);
            namespace = (!s.is_empty()).then_some(s);
        }
    }
    Some(Raw {
        value,
        name,
        name_offset,
        namespace,
        namespace_offset,
    })
}

/// One run of entries: `__ksymtab` or `__ksymtab_gpl`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Table {
    /// File offset of the first entry.
    pub offset: usize,
    /// Its address.
    pub vaddr: u64,
    /// The number of entries.
    pub count: usize,
    /// File offset of this table's CRC words, one per entry.
    pub crc: Option<usize>,
    /// File offset of this table's `__kflagstab` bytes, one per entry (v7.1 on).
    pub flags: Option<usize>,
    /// Whether the whole table is `_gpl`; `None` when it is not known from the table.
    pub gpl: Option<bool>,
}

/// How the tables were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// By section name, or by the `__start_` and `__stop_` symbols.
    Sections,
    /// By searching the loaded bytes; a result of this kind is a hypothesis that passed the checks.
    Search,
}

/// What became of the CRC table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrcState {
    /// Every table has a CRC word per entry.
    Found,
    /// The layout leaves no room for one (`CONFIG_MODVERSIONS` off).
    Absent,
    /// The bytes after the tables match no known arrangement; no CRC is reported.
    Unrecognised,
}

/// The exported symbol tables of an image.
#[derive(Debug, Clone, Copy)]
pub struct Ksymtab<'a> {
    image: KsymImage<'a>,
    layout: EntryLayout,
    tables: [Table; MAX_TABLES],
    count: usize,
    method: Method,
    crc: CrcState,
    relative_crc: bool,
}

/// One exported symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export<'a> {
    /// The address of the entry itself.
    pub entry: u64,
    /// The exported name.
    pub name: &'a [u8],
    /// The address it names, at its link-time value.
    pub value: u64,
    /// The symbol namespace; `None` for none (a null field or an empty string).
    pub namespace: Option<&'a [u8]>,
    /// The `CONFIG_MODVERSIONS` CRC, when a CRC table was found.
    pub crc: Option<u32>,
    /// Exported with `EXPORT_SYMBOL_GPL`; `None` when the image does not say.
    pub gpl_only: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Run {
    offset: usize,
    count: usize,
}

/// The longest runs seen for one layout.
struct Runs {
    run: [Run; MAX_RUNS],
    len: usize,
}

impl Runs {
    fn push(&mut self, r: Run) {
        if self.len < MAX_RUNS {
            self.run[self.len] = r;
            self.len += 1;
        } else if let Some(min) = self.run.iter_mut().min_by_key(|x| x.count) {
            if min.count < r.count {
                *min = r;
            }
        }
    }

    fn all(&self) -> &[Run] {
        &self.run[..self.len]
    }
}

/// Entries from `at` that resolve and whose names do not decrease.
fn run_length(
    img: &KsymImage<'_>,
    layout: EntryLayout,
    size: usize,
    at: usize,
    end: usize,
) -> usize {
    let mut n = 0;
    let mut last: &[u8] = b"";
    let mut off = at;
    while n < MAX_EXPORTS && off.checked_add(size).is_some_and(|e| e <= end) {
        match entry(img, layout, off) {
            // The linker script sorts the entries by name and the loader relies on it (`bsearch`).
            Some(e) if e.name >= last => last = e.name,
            _ => break,
        }
        n += 1;
        off += size;
    }
    n
}

fn scan(img: &KsymImage<'_>, layout: EntryLayout) -> Runs {
    let size = layout.size(if img.wide { 64 } else { 32 });
    // 4 or 8, so it fits any `usize`.
    let align = if layout.alignment(img.wide) == 8 {
        8
    } else {
        4
    };
    let mut runs = Runs {
        run: [Run::default(); MAX_RUNS],
        len: 0,
    };
    for l in img.loads() {
        let end = l.offset + l.filesz;
        let skew = usize::try_from(l.vaddr % align as u64).unwrap_or(0);
        let mut at = l.offset + (align - skew) % align;
        while at < end {
            let n = run_length(img, layout, size, at, end);
            if n >= MIN_RUN {
                runs.push(Run {
                    offset: at,
                    count: n,
                });
                // Skip the run, staying on the alignment grid.
                at += (n * size).next_multiple_of(align);
            } else {
                at += align;
            }
        }
    }
    runs
}

/// The longest run and the runs that touch it, in address order.
fn chain(runs: &Runs, size: usize) -> ([Run; MAX_TABLES], usize) {
    let mut out = [Run::default(); MAX_TABLES];
    let Some(&best) = runs.all().iter().max_by_key(|r| r.count) else {
        return (out, 0);
    };
    let touches = |a: &Run, b: &Run| {
        let end = a.offset + a.count * size;
        b.offset >= end && b.offset - end < size.min(SLACK)
    };
    let mut first = best;
    let mut steps = 0;
    while let Some(&p) = runs.all().iter().find(|p| touches(p, &first)) {
        first = p;
        steps += 1;
        if steps >= MAX_TABLES {
            break;
        }
    }
    out[0] = first;
    let mut len = 1;
    while len < MAX_TABLES {
        let Some(&next) = runs.all().iter().find(|n| touches(&out[len - 1], n)) else {
            break;
        };
        out[len] = next;
        len += 1;
    }
    (out, len)
}

impl<'a> Ksymtab<'a> {
    /// Searches the loaded bytes for the tables. Every layout the machine allows is tried and the longest sorted
    /// run wins, with its neighbours: two touching runs are `__ksymtab` and `__ksymtab_gpl`, in that order. The
    /// name order is what separates them, so a damaged table whose order breaks with at least [`MIN_RUN`] sorted
    /// entries left reads the same way; after a break with fewer left, those entries are dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when no run of [`MIN_RUN`] entries exists under any layout.
    pub fn search(image: &KsymImage<'a>) -> Result<Self, Error> {
        let mut best: Option<(EntryLayout, [Run; MAX_TABLES], usize, usize)> = None;
        for layout in EntryLayout::ALL {
            if !layout.possible_on(image.machine) {
                continue;
            }
            let size = layout.size(if image.wide { 64 } else { 32 });
            let (runs, len) = chain(&scan(image, layout), size);
            let total: usize = runs[..len].iter().map(|r| r.count).sum();
            if total > best.map_or(0, |b| b.3) {
                best = Some((layout, runs, len, total));
            }
        }
        let (layout, runs, len, _) = best.ok_or(Error::Missing)?;
        let mut tables = [Table::default(); MAX_TABLES];
        for (i, (t, r)) in tables.iter_mut().zip(&runs[..len]).enumerate() {
            *t = Table {
                offset: r.offset,
                vaddr: image.vaddr_of(r.offset).ok_or(Error::Missing)?,
                count: r.count,
                crc: None,
                flags: None,
                gpl: (len == 2).then_some(i == 1),
            };
        }
        let mut found = Self {
            image: *image,
            layout,
            tables,
            count: len,
            method: Method::Search,
            crc: CrcState::Unrecognised,
            relative_crc: false,
        };
        found.place_crc_and_flags();
        Ok(found)
    }

    /// The linker script puts `__ksymtab` (and `_gpl`), `__kcrctab` (and `_gpl`), `__kflagstab` and
    /// `__ksymtab_strings` in that order, so the gap between the last entry and the first string says which of the
    /// CRC and flag arrays are there.
    fn place_crc_and_flags(&mut self) {
        let size = self.entry_size();
        let total: usize = self.tables().iter().map(|t| t.count).sum();
        let Some(last) = self.tables().last() else {
            return;
        };
        let end = last.offset + last.count * size;
        let lowest = self
            .raw_entries()
            .map(|(_, _, e)| {
                e.namespace_offset
                    .map_or(e.name_offset, |n| n.min(e.name_offset))
            })
            .min();
        let Some(gap) = lowest.and_then(|s| s.checked_sub(end)) else {
            return;
        };
        let data = self.image.data;
        let fits = |units: usize| gap >= units * total && gap - units * total < SLACK;
        let usable_flags = |at: usize| {
            data.get(at..at.checked_add(total)?)
                .filter(|f| f.iter().all(|&b| b <= 1))
                .map(|_| at)
        };
        // Missing CRCs are written as zero; a table of mostly zeros or one value is not CRCs.
        let crcs_plausible = |at: usize| {
            if self.crcs_are_relative(at, total) {
                return true;
            }
            let word = |i: usize| self.image.word32(at + 4 * i);
            let nonzero = (0..total)
                .filter(|&i| word(i).is_some_and(|w| w != 0))
                .count();
            let varied = (1..total).any(|i| word(i) != word(0));
            nonzero * 2 > total && varied
        };
        let (crc_at, flag_at) =
            if fits(5) && crcs_plausible(end) && usable_flags(end + 4 * total).is_some() {
                (Some(end), usable_flags(end + 4 * total))
            } else if fits(4) && crcs_plausible(end) {
                (Some(end), None)
            } else if self.count == 1 && fits(1) && usable_flags(end).is_some() {
                (None, usable_flags(end))
            } else if gap < SLACK {
                (None, None)
            } else {
                return;
            };
        self.crc = if crc_at.is_some() {
            CrcState::Found
        } else {
            CrcState::Absent
        };
        self.relative_crc = crc_at.is_some_and(|at| self.crcs_are_relative(at, total));
        let mut done = 0;
        let count = self.count;
        for t in &mut self.tables[..count] {
            t.crc = crc_at.map(|a| a + 4 * done);
            t.flags = flag_at.map(|a| a + done);
            done += t.count;
        }
    }

    /// Powerpc up to v5.18 (`CONFIG_MODULE_REL_CRCS`) stores the distance from the slot to the word holding the
    /// CRC. Every slot then points into the image, which literal CRCs do not do.
    fn crcs_are_relative(&self, at: usize, total: usize) -> bool {
        matches!(self.image.machine, None | Some(EM_PPC | EM_PPC64))
            && (0..total).all(|i| {
                let slot = at + 4 * i;
                self.image.word32(slot) != Some(0) && self.relative_target(slot).is_some()
            })
    }

    fn relative_target(&self, slot: usize) -> Option<usize> {
        let delta = sign_extend(self.image.word32(slot)?);
        let target = self.image.vaddr_of(slot)?.wrapping_add(delta) & self.image.mask();
        self.image.offset_of(target)
    }

    /// The tables of an ELF `vmlinux` that has section headers: by the names `__ksymtab`, `__ksymtab_gpl`,
    /// `__kcrctab`, `__kcrctab_gpl` and `__kflagstab`, or by the `__start_` and `__stop_` symbols of those names.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither names a non-empty table, [`Error::Malformed`] when a table does not hold
    /// whole entries of any layout or its names are not sorted, and the errors of the ELF readers.
    pub fn from_sections(d: &'a [u8]) -> Result<Self, Error> {
        let vm = Vmlinux::parse(d)?;
        let image = KsymImage::from_vmlinux(d, &vm)?;
        let found = Sections::read(&image)?;
        let tables: [(Option<Span>, Option<Span>, Option<bool>); 2] = [
            (found.ksymtab, found.kcrctab, Some(false)),
            (found.ksymtab_gpl, found.kcrctab_gpl, Some(true)),
        ];
        let two_tables = found.ksymtab_gpl.is_some();
        let mut last_error = Error::Missing;
        'layout: for layout in EntryLayout::ALL {
            if !layout.possible_on(image.machine) {
                continue;
            }
            let size = layout.size(if image.wide { 64 } else { 32 });
            let mut out = Self {
                image,
                layout,
                tables: [Table::default(); MAX_TABLES],
                count: 0,
                method: Method::Sections,
                crc: CrcState::Absent,
                relative_crc: false,
            };
            for &(span, crc, gpl) in &tables {
                let Some(span) = span else { continue };
                let count = span.size / size;
                let offset = image.offset_of(span.vaddr);
                let Some(offset) = offset.filter(|_| span.size % size == 0 && count <= MAX_EXPORTS)
                else {
                    last_error = Error::Malformed;
                    continue 'layout;
                };
                if run_length(&image, layout, size, offset, offset + span.size) != count {
                    last_error = Error::Malformed;
                    continue 'layout;
                }
                let crc = match crc {
                    Some(c) => {
                        let at = (c.size == 4 * count)
                            .then(|| image.offset_of(c.vaddr))
                            .flatten()
                            .filter(|&a| a.checked_add(c.size).is_some_and(|e| e <= d.len()));
                        out.crc = match (at, out.crc) {
                            (Some(_), CrcState::Absent | CrcState::Found) => CrcState::Found,
                            _ => CrcState::Unrecognised,
                        };
                        at
                    }
                    None => None,
                };
                let flags = found
                    .kflagstab
                    .filter(|f| !two_tables && f.size == count)
                    .and_then(|f| image.offset_of(f.vaddr))
                    .filter(|&a| a.checked_add(count).is_some_and(|e| e <= d.len()));
                out.tables[out.count] = Table {
                    offset,
                    vaddr: span.vaddr,
                    count,
                    crc,
                    flags,
                    gpl: two_tables.then_some(gpl == Some(true)),
                };
                out.count += 1;
            }
            if out.count == 0 {
                return Err(Error::Missing);
            }
            let total: usize = out.tables().iter().map(|t| t.count).sum();
            if let Some(at) = out.tables[0].crc {
                out.relative_crc = out.crcs_are_relative(at, total);
            }
            return Ok(out);
        }
        Err(last_error)
    }

    /// The entry layout.
    #[must_use]
    pub const fn layout(&self) -> EntryLayout {
        self.layout
    }

    /// How the tables were found.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// Whether a CRC table was found.
    #[must_use]
    pub const fn crc_state(&self) -> CrcState {
        self.crc
    }

    /// The tables in address order.
    #[must_use]
    pub fn tables(&self) -> &[Table] {
        &self.tables[..self.count]
    }

    /// The size of one entry.
    #[must_use]
    pub const fn entry_size(&self) -> usize {
        self.layout.size(if self.image.wide { 64 } else { 32 })
    }

    /// The number of exports in all tables.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tables().iter().map(|t| t.count).sum()
    }

    /// True when there is no export (a value of this type always has one).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file range covered by the names and namespaces the entries point at.
    #[must_use]
    pub fn strings_range(&self) -> Option<core::ops::Range<usize>> {
        self.raw_entries().fold(None, |acc, (_, _, e)| {
            let mut lo = e.name_offset;
            let mut hi = e.name_offset + e.name.len() + 1;
            if let Some(n) = e.namespace_offset {
                lo = lo.min(n);
                hi = hi.max(n + e.namespace.map_or(0, <[u8]>::len) + 1);
            }
            Some(acc.map_or(lo..hi, |r: core::ops::Range<usize>| {
                r.start.min(lo)..r.end.max(hi)
            }))
        })
    }

    fn raw_entries(&self) -> impl Iterator<Item = (Table, usize, Raw<'a>)> + '_ {
        let size = self.entry_size();
        self.tables().iter().flat_map(move |&t| {
            (0..t.count).filter_map(move |i| {
                entry(&self.image, self.layout, t.offset + i * size).map(|e| (t, i, e))
            })
        })
    }

    /// Every export, table by table in address order.
    pub fn exports(&self) -> impl Iterator<Item = Export<'a>> + '_ {
        let size = self.entry_size();
        self.raw_entries().map(move |(t, i, e)| Export {
            entry: t.vaddr.wrapping_add((i * size) as u64) & self.image.mask(),
            name: e.name,
            value: e.value,
            namespace: e.namespace,
            crc: t.crc.and_then(|at| {
                let slot = at + 4 * i;
                if self.relative_crc {
                    self.image.word32(self.relative_target(slot)?)
                } else {
                    self.image.word32(slot)
                }
            }),
            gpl_only: match t.flags {
                // `KSYM_FLAG_GPL_ONLY` is bit 0.
                Some(at) => self.image.data.get(at + i).map(|f| f & 1 != 0),
                None => t.gpl,
            },
        })
    }
}

/// A run of NUL-terminated printable strings that holds the names every kernel exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringRun {
    /// File offset of the first string.
    pub offset: usize,
    /// Length in bytes, the last terminator included.
    pub len: usize,
    /// The number of non-empty strings.
    pub strings: usize,
}

/// Candidates for `__ksymtab_strings`; see [`find_ksym_strings`].
#[derive(Debug, Clone)]
pub struct StringRuns<'a> {
    data: &'a [u8],
    pos: usize,
}

/// Looks for runs of at least 32 NUL-terminated printable strings (a single empty string may sit between two)
/// that hold names ending in `printk`, `kfree` and `init_uts_ns`; the linker may merge a name into the tail of a
/// longer one. Candidates, not findings: a BTF string table passes too. [`Ksymtab::strings_range`] is the range
/// the entries point at.
#[must_use]
pub const fn find_ksym_strings(data: &[u8]) -> StringRuns<'_> {
    StringRuns { data, pos: 0 }
}

impl StringRuns<'_> {
    /// The length of the non-empty printable string at `at`, terminator excluded.
    fn string_at(&self, at: usize) -> Option<usize> {
        let rest = self.data.get(at..)?;
        let n = rest
            .iter()
            .take(MAX_NAME)
            .position(|&b| !(0x21..0x7f).contains(&b))?;
        (n > 0 && rest[n] == 0).then_some(n)
    }
}

impl Iterator for StringRuns<'_> {
    type Item = StringRun;

    fn next(&mut self) -> Option<StringRun> {
        while self.pos < self.data.len() {
            let start = self.pos;
            let (mut at, mut end, mut strings, mut probes) = (start, start, 0, 0u8);
            loop {
                if let Some(n) = self.string_at(at) {
                    let s = &self.data[at..at + n];
                    for (bit, probe) in [&b"printk"[..], b"kfree", b"init_uts_ns"]
                        .iter()
                        .enumerate()
                    {
                        if s.ends_with(probe) {
                            probes |= 1 << bit;
                        }
                    }
                    strings += 1;
                    at += n + 1;
                    end = at;
                } else if strings > 0 && at == end && self.data.get(at) == Some(&0) {
                    at += 1;
                } else {
                    break;
                }
            }
            // Past the run, or past the byte that could not start one.
            self.pos = if strings > 0 { end } else { start + 1 };
            if strings >= MIN_STRINGS && probes == 0b111 {
                return Some(StringRun {
                    offset: start,
                    len: end - start,
                    strings,
                });
            }
        }
        None
    }
}

/// An address and a size in the image.
#[derive(Debug, Clone, Copy)]
struct Span {
    vaddr: u64,
    size: usize,
}

/// The tables as the section headers or symbols name them.
#[derive(Debug, Default)]
struct Sections {
    ksymtab: Option<Span>,
    ksymtab_gpl: Option<Span>,
    kcrctab: Option<Span>,
    kcrctab_gpl: Option<Span>,
    kflagstab: Option<Span>,
}

const NAMES: [&[u8]; 5] = [
    b"__ksymtab",
    b"__ksymtab_gpl",
    b"__kcrctab",
    b"__kcrctab_gpl",
    b"__kflagstab",
];

/// The fields of one section header this module reads (gABI Figure 4-8).
#[derive(Clone, Copy)]
struct Shdr {
    name: u32,
    kind: u32,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entry_size: u64,
}

struct Headers<'a> {
    data: &'a [u8],
    wide: bool,
    endian: Endian,
    table: usize,
    size: usize,
    count: usize,
}

impl Headers<'_> {
    fn get(&self, i: usize) -> Option<Shdr> {
        if i >= self.count {
            return None;
        }
        let (d, e, at) = (self.data, self.endian, self.table + i * self.size);
        let word = |o: usize| u32_e(d, at + o, e).ok();
        let long = |o: usize| u64_e(d, at + o, e).ok();
        let off = |narrow: usize, wide: usize| {
            if self.wide {
                long(wide)
            } else {
                word(narrow).map(u64::from)
            }
        };
        Some(Shdr {
            name: word(0)?,
            kind: word(4)?,
            addr: off(12, 16)?,
            offset: off(16, 24)?,
            size: off(20, 32)?,
            link: word(if self.wide { 40 } else { 24 })?,
            entry_size: off(36, 56)?,
        })
    }

    /// The bytes of a section.
    fn bytes(&self, s: &Shdr) -> Option<&[u8]> {
        let start = usize::try_from(s.offset).ok()?;
        let len = usize::try_from(s.size).ok()?;
        self.data.get(start..start.checked_add(len)?)
    }

    fn string(table: &[u8], at: u32) -> Option<&[u8]> {
        let rest = table.get(usize::try_from(at).ok()?..)?;
        let head = &rest[..rest.len().min(MAX_NAME)];
        head.iter().position(|&b| b == 0).map(|n| &head[..n])
    }
}

impl Sections {
    fn read(img: &KsymImage<'_>) -> Result<Self, Error> {
        const SHT_SYMTAB: u32 = 2;
        let (d, e) = (img.data, img.endian);
        let (shoff, at) = if img.wide {
            (u64_e(d, 40, e)?, 58)
        } else {
            (u64::from(u32_e(d, 32, e)?), 46)
        };
        let size = usize::from(u16_e(d, at, e)?);
        let count = usize::from(u16_e(d, at + 2, e)?);
        let names = usize::from(u16_e(d, at + 4, e)?);
        if shoff == 0 || count == 0 {
            return Err(Error::Missing);
        }
        if size < if img.wide { 64 } else { 40 } {
            return Err(Error::Malformed);
        }
        let table = usize::try_from(shoff).map_err(|_| Error::OutOfRange)?;
        if size
            .checked_mul(count)
            .and_then(|n| n.checked_add(table))
            .is_none_or(|end| end > d.len())
        {
            return Err(Error::OutOfRange);
        }
        let h = Headers {
            data: d,
            wide: img.wide,
            endian: e,
            table,
            size,
            count,
        };
        let name_table = h
            .get(names)
            .and_then(|s| h.bytes(&s))
            .ok_or(Error::OutOfRange)?;
        let mut spans: [Option<Span>; 5] = [None; 5];
        let mut symtab = None;
        for i in 0..count {
            let s = h.get(i).ok_or(Error::OutOfRange)?;
            if s.kind == SHT_SYMTAB {
                symtab = Some(s);
            }
            let Some(name) = Headers::string(name_table, s.name) else {
                continue;
            };
            if let Some(n) = NAMES.iter().position(|&x| x == name) {
                let size = usize::try_from(s.size).map_err(|_| Error::OutOfRange)?;
                spans[n] = (size != 0).then_some(Span {
                    vaddr: s.addr,
                    size,
                });
            }
        }
        if spans[0].is_none() && spans[1].is_none() {
            if let Some(symtab) = symtab {
                spans = Self::from_symbols(&h, &symtab)?;
            }
        }
        let [ksymtab, ksymtab_gpl, kcrctab, kcrctab_gpl, kflagstab] = spans;
        if ksymtab.is_none() && ksymtab_gpl.is_none() {
            return Err(Error::Missing);
        }
        Ok(Self {
            ksymtab,
            ksymtab_gpl,
            kcrctab,
            kcrctab_gpl,
            kflagstab,
        })
    }

    /// The spans between `__start_X` and `__stop_X` (gABI Figure 4-18 symbols).
    fn from_symbols(h: &Headers<'_>, symtab: &Shdr) -> Result<[Option<Span>; 5], Error> {
        let symbols = h.bytes(symtab).ok_or(Error::OutOfRange)?;
        let link = usize::try_from(symtab.link).map_err(|_| Error::OutOfRange)?;
        let strings = h
            .get(link)
            .and_then(|s| h.bytes(&s))
            .ok_or(Error::OutOfRange)?;
        let size = usize::try_from(symtab.entry_size).map_err(|_| Error::Malformed)?;
        if size < if h.wide { 24 } else { 16 } {
            return Err(Error::Malformed);
        }
        let mut start = [None; 5];
        let mut stop = [None; 5];
        for sym in symbols.chunks_exact(size) {
            let name = u32_e(sym, 0, h.endian)?;
            let Some(name) = Headers::string(strings, name) else {
                continue;
            };
            let (slot, rest) = if let Some(rest) = name.strip_prefix(b"__start_") {
                (&mut start, rest)
            } else if let Some(rest) = name.strip_prefix(b"__stop_") {
                (&mut stop, rest)
            } else {
                continue;
            };
            // `__start___ksymtab` is `__start_` followed by the section name.
            if let Some(n) = NAMES.iter().position(|&x| x == rest) {
                slot[n] = Some(if h.wide {
                    u64_e(sym, 8, h.endian)?
                } else {
                    u64::from(u32_e(sym, 4, h.endian)?)
                });
            }
        }
        let mut spans = [None; 5];
        for (span, (a, b)) in spans.iter_mut().zip(start.into_iter().zip(stop)) {
            if let (Some(a), Some(b)) = (a, b) {
                let size = b
                    .checked_sub(a)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(Error::Malformed)?;
                *span = (size != 0).then_some(Span { vaddr: a, size });
            }
        }
        Ok(spans)
    }
}
