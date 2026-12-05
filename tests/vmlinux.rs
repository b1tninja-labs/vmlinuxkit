//! Tests for the `vmlinux` rows of `ROADMAP.md`; stubs for unbuilt rows are filled in when the row is built,
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]
//! never deleted. The ELF images are written by an emitter typed from the gABI figures (4-3 and 5-1 for the
//! headers, 5-7 for notes), not from the reader.

use vmlinuxkit::{Error, KnownNote, LinkBase, Note, PT_LOAD, PT_NOTE, Vmlinux};

struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn w16(b: &mut [u8], at: usize, v: u16, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 2].copy_from_slice(&x);
}
fn w32(b: &mut [u8], at: usize, v: u32, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 4].copy_from_slice(&x);
}
fn w64(b: &mut [u8], at: usize, v: u64, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 8].copy_from_slice(&x);
}

/// Elf64_Ehdr (64 bytes) then `phdrs` at `phoff`, with the image padded to `len`.
fn elf64(entry: u64, phdrs: &[Phdr], phentsize: u16, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    w16(&mut b, 16, 2, false); // e_type ET_EXEC
    w16(&mut b, 18, 62, false); // e_machine EM_X86_64
    w32(&mut b, 20, 1, false);
    w64(&mut b, 24, entry, false);
    w64(&mut b, 32, 64, false); // e_phoff
    w16(&mut b, 52, 64, false); // e_ehsize
    w16(&mut b, 54, phentsize, false);
    w16(&mut b, 56, u16::try_from(phdrs.len()).unwrap(), false);
    for (i, p) in phdrs.iter().enumerate() {
        let at = 64 + i * usize::from(phentsize);
        if at + 56 > b.len() {
            break;
        }
        w32(&mut b, at, p.kind, false);
        w32(&mut b, at + 4, p.flags, false);
        w64(&mut b, at + 8, p.offset, false);
        w64(&mut b, at + 16, p.vaddr, false);
        w64(&mut b, at + 24, p.paddr, false);
        w64(&mut b, at + 32, p.filesz, false);
        w64(&mut b, at + 40, p.memsz, false);
        w64(&mut b, at + 48, p.align, false);
    }
    b
}

/// Elf32_Ehdr (52 bytes), big-endian, then Elf32_Phdr entries.
fn elf32_be(entry: u32, phdrs: &[Phdr], len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 1;
    b[5] = 2;
    b[6] = 1;
    w16(&mut b, 16, 2, true);
    w16(&mut b, 18, 8, true); // EM_MIPS
    w32(&mut b, 20, 1, true);
    w32(&mut b, 24, entry, true);
    w32(&mut b, 28, 52, true); // e_phoff
    w16(&mut b, 40, 52, true);
    w16(&mut b, 42, 32, true); // e_phentsize
    w16(&mut b, 44, u16::try_from(phdrs.len()).unwrap(), true);
    for (i, p) in phdrs.iter().enumerate() {
        let at = 52 + i * 32;
        w32(&mut b, at, p.kind, true);
        w32(&mut b, at + 4, u32::try_from(p.offset).unwrap(), true);
        w32(&mut b, at + 8, u32::try_from(p.vaddr).unwrap(), true);
        w32(&mut b, at + 12, u32::try_from(p.paddr).unwrap(), true);
        w32(&mut b, at + 16, u32::try_from(p.filesz).unwrap(), true);
        w32(&mut b, at + 20, u32::try_from(p.memsz).unwrap(), true);
        w32(&mut b, at + 24, p.flags, true);
        w32(&mut b, at + 28, u32::try_from(p.align).unwrap(), true);
    }
    b
}

fn load(offset: u64, vaddr: u64, paddr: u64, filesz: u64, memsz: u64) -> Phdr {
    Phdr {
        kind: 1,
        flags: 5,
        offset,
        vaddr,
        paddr,
        filesz,
        memsz,
        align: 0x20_0000,
    }
}

fn note_seg(offset: u64, size: u64, align: u64) -> Phdr {
    Phdr {
        kind: 4,
        flags: 4,
        offset,
        vaddr: 0,
        paddr: 0,
        filesz: size,
        memsz: size,
        align,
    }
}

#[test]
fn vmlinux_elf() {
    // The x86-64 default: text at __START_KERNEL (0xffffffff81000000) over physical 0x1000000, a data
    // segment above it, a memsz-0 load, a note segment. Listed with the highest load first to show that the
    // link base is a minimum and not the first entry.
    let phdrs = [
        load(0x1000, 0xffff_ffff_8200_0000, 0x200_0000, 0x100, 0x400),
        load(0x2000, 0xffff_ffff_8100_0000, 0x100_0000, 0x200, 0x200),
        load(0x3000, 0xffff_ffff_8000_0000, 0, 0, 0),
        note_seg(0x4000, 0x10, 4),
        // The per-CPU segment of an x86-64 SMP kernel: read-write, linked at 0.
        Phdr {
            flags: 6,
            ..load(0x4010, 0, 0x300_0000, 0x10, 0x30)
        },
    ];
    let img = elf64(0xffff_ffff_8100_0123, &phdrs, 56, 0x5000);
    let v = Vmlinux::parse(&img).expect("vmlinux");
    assert_eq!(v.entry(), 0xffff_ffff_8100_0123);
    assert_eq!(v.header().machine, 62);
    assert_eq!(v.segment_count(), 5);
    let loads: Vec<_> = v.load_segments().collect();
    assert_eq!(loads.len(), 4);
    assert_eq!(loads[0].vaddr, 0xffff_ffff_8200_0000);
    assert_eq!(loads[0].paddr, 0x200_0000);
    assert_eq!((loads[0].filesz, loads[0].memsz), (0x100, 0x400));
    assert_eq!(loads[0].offset, 0x1000);
    assert_eq!(loads[0].align, 0x20_0000);
    assert_eq!(loads[0].flags, 5);
    assert!(loads[0].is_load());
    assert_eq!(
        v.link_base(),
        Some(LinkBase {
            vaddr: 0xffff_ffff_8100_0000,
            paddr: 0x100_0000
        })
    );
    assert_eq!(v.segments().count(), 5);
    assert_eq!(v.segment(3).unwrap().kind, PT_NOTE);
    assert!(v.segment(5).is_none());
    assert_eq!(loads[1].data(&img).unwrap().len(), 0x200);
    // A larger e_phentsize is allowed (the table is read by stride).
    let wide = elf64(1, &phdrs, 64, 0x5000);
    let v = Vmlinux::parse(&wide).unwrap();
    assert_eq!(v.segment(1).unwrap().vaddr, 0xffff_ffff_8100_0000);
    assert_eq!(v.segment(3).unwrap().kind, PT_NOTE);

    // With no executable load the lowest loadable segment is the base.
    let rw = elf64(
        0,
        &[
            Phdr {
                flags: 6,
                ..load(0x1000, 0x9000, 0x9000, 4, 4)
            },
            Phdr {
                flags: 6,
                ..load(0x1010, 0x8000, 0x8000, 4, 4)
            },
        ],
        56,
        0x2000,
    );
    assert_eq!(
        Vmlinux::parse(&rw).unwrap().link_base(),
        Some(LinkBase {
            vaddr: 0x8000,
            paddr: 0x8000
        })
    );

    // Only a memsz-0 load: there is no link base.
    let none = elf64(0, &[load(0x1000, 0x1000, 0x1000, 0, 0)], 56, 0x2000);
    assert_eq!(Vmlinux::parse(&none).unwrap().link_base(), None);

    // A 32-bit big-endian ELF reads through the other program header layout (Figure 5-1).
    let phdrs32 = [
        load(0x1000, 0x8000_0000, 0x0010_0000, 0x40, 0x80),
        note_seg(0x1100, 0x20, 4),
    ];
    let img32 = elf32_be(0x8000_0400, &phdrs32, 0x2000);
    let v = Vmlinux::parse(&img32).unwrap();
    assert_eq!(v.header().bits, 32);
    assert_eq!(v.entry(), 0x8000_0400);
    let s = v.segment(0).unwrap();
    assert_eq!(
        (
            s.kind, s.offset, s.vaddr, s.paddr, s.filesz, s.memsz, s.flags
        ),
        (PT_LOAD, 0x1000, 0x8000_0000, 0x10_0000, 0x40, 0x80, 5)
    );
    assert_eq!(
        v.link_base(),
        Some(LinkBase {
            vaddr: 0x8000_0000,
            paddr: 0x10_0000
        })
    );
}

#[test]
fn vmlinux_elf_hostile() {
    let phdrs = [load(0x1000, 0x1000, 0x1000, 0x10, 0x10)];
    let good = elf64(0, &phdrs, 56, 0x1100);
    assert!(Vmlinux::parse(&good).is_ok());
    // Not an ELF, empty, one-byte-short at every length: typed errors, no panic.
    assert_eq!(Vmlinux::parse(b"").err(), Some(Error::Truncated));
    assert_eq!(Vmlinux::parse(b"MZ").err(), Some(Error::Truncated));
    assert_eq!(Vmlinux::parse(&[0; 128]).err(), Some(Error::BadMagic));
    for n in 0..good.len().min(0x200) {
        let v = Vmlinux::parse(&good[..n]);
        if let Ok(v) = v {
            for s in v.segments() {
                let _ = s.data(&good[..n]);
            }
            for n in v.notes() {
                let _ = n;
            }
        }
    }
    // No program headers.
    let none = elf64(0, &[], 56, 0x100);
    assert_eq!(Vmlinux::parse(&none).err(), Some(Error::Missing));
    // e_phentsize smaller than the class's program header.
    let small = elf64(0, &phdrs, 55, 0x1100);
    assert_eq!(Vmlinux::parse(&small).err(), Some(Error::Malformed));
    // The table does not fit: e_phoff past the end, and a count that runs off the end.
    let mut far = good.clone();
    w64(&mut far, 32, 0xffff_ffff_ffff_fff0, false);
    assert_eq!(Vmlinux::parse(&far).err(), Some(Error::OutOfRange));
    let mut many = good.clone();
    w16(&mut many, 56, 0xffff, false);
    assert_eq!(Vmlinux::parse(&many).err(), Some(Error::OutOfRange));
    // A segment whose file range lies outside the image: data() says so, the table still reads.
    let mut out = good.clone();
    w64(&mut out, 64 + 8, u64::MAX - 4, false);
    let v = Vmlinux::parse(&out).unwrap();
    assert_eq!(v.segment(0).unwrap().data(&out), Err(Error::OutOfRange));
    let mut out = good.clone();
    w64(&mut out, 64 + 32, 1 << 40, false); // p_filesz
    let v = Vmlinux::parse(&out).unwrap();
    assert_eq!(v.segment(0).unwrap().data(&out), Err(Error::OutOfRange));
    // An unknown ELF class or data encoding is a bad magic from the shared header reader.
    let mut class = good.clone();
    class[4] = 3;
    assert_eq!(Vmlinux::parse(&class).err(), Some(Error::BadMagic));
}

/// One note as Figure 5-7 lays it out: three words, the name, padding, the descriptor, padding.
fn note(name: &[u8], kind: u32, desc: &[u8], align: usize, be: bool) -> Vec<u8> {
    let pad = |v: &mut Vec<u8>| {
        while v.len() % align != 0 {
            v.push(0);
        }
    };
    let mut v = Vec::new();
    for w in [
        u32::try_from(name.len()).unwrap(),
        u32::try_from(desc.len()).unwrap(),
        kind,
    ] {
        v.extend_from_slice(&if be { w.to_be_bytes() } else { w.to_le_bytes() });
    }
    v.extend_from_slice(name);
    pad(&mut v);
    v.extend_from_slice(desc);
    pad(&mut v);
    v
}

fn with_notes(blob: &[u8], align: u64) -> Vec<u8> {
    let mut img = elf64(
        0,
        &[note_seg(0x200, blob.len() as u64, align)],
        56,
        0x200 + blob.len(),
    );
    img[0x200..].copy_from_slice(blob);
    img
}

fn collect(img: &[u8]) -> Vec<Result<Note<'_>, Error>> {
    Vmlinux::parse(img).unwrap().notes().collect()
}

#[test]
fn vmlinux_notes() {
    let build_id: Vec<u8> = (0u8..20).collect();
    let mut blob = Vec::new();
    // `Linux` type 0x100: the build salt, `.asciz`; here "salt" and its NUL.
    blob.extend(note(b"Linux\0", 0x100, b"salt\0", 4, false));
    // A `Linux` note of a type this crate does not decode stays raw.
    blob.extend(note(b"Linux\0", 0x101, &[0, 0, 0, 0], 4, false));
    // Xen: PHYS32_ENTRY (18), a pointer-sized value; PHYS32_RELOC (19), three words; a type not decoded.
    blob.extend(note(
        b"Xen\0",
        18,
        &0x0100_0000_dead_u64.to_le_bytes(),
        4,
        false,
    ));
    let mut reloc = Vec::new();
    for w in [0x20_0000u32, 0x100_0000, 0x3fff_ffff] {
        reloc.extend_from_slice(&w.to_le_bytes());
    }
    blob.extend(note(b"Xen\0", 19, &reloc, 4, false));
    blob.extend(note(b"Xen\0", 6, b"linux\0", 4, false));
    // GNU build-id (type 3), a zero-length name and a note with an empty descriptor.
    blob.extend(note(b"GNU\0", 3, &build_id, 4, false));
    blob.extend(note(b"", 7, &[1, 2, 3], 4, false));
    blob.extend(note(b"GNU\0", 5, &[], 4, false));
    let img = with_notes(&blob, 4);
    let notes = collect(&img);
    assert_eq!(notes.len(), 8);
    let n: Vec<Note<'_>> = notes.into_iter().map(Result::unwrap).collect();
    assert_eq!(n[0].name, b"Linux");
    assert_eq!(n[0].kind, 0x100);
    assert_eq!(n[0].known(), KnownNote::LinuxBuildSalt(b"salt"));
    assert_eq!(n[0].desc, b"salt\0");
    assert_eq!(n[1].known(), KnownNote::Unknown);
    assert_eq!(n[1].desc, &[0, 0, 0, 0]);
    assert_eq!(n[2].known(), KnownNote::XenPhys32Entry(0x0100_0000_dead));
    assert_eq!(
        n[3].known(),
        KnownNote::XenPhys32Reloc {
            align: Some(0x20_0000),
            min_addr: Some(0x100_0000),
            max_addr: Some(0x3fff_ffff)
        }
    );
    assert_eq!(n[4].known(), KnownNote::Unknown);
    assert_eq!(n[4].desc, b"linux\0");
    assert_eq!(n[5].known(), KnownNote::GnuBuildId(&build_id));
    assert_eq!(
        (n[6].name, n[6].kind, n[6].desc),
        (&b""[..], 7, &[1, 2, 3][..])
    );
    assert_eq!(n[6].known(), KnownNote::Unknown);
    assert_eq!((n[7].name, n[7].kind, n[7].desc.len()), (&b"GNU"[..], 5, 0));
    assert_eq!(n[7].known(), KnownNote::Unknown);

    // Descriptor sizes decide the Xen readings: a 4-byte entry, a one-word reloc, an odd size.
    let mut blob = note(b"Xen\0", 18, &0x1000u32.to_le_bytes(), 4, false);
    blob.extend(note(b"Xen\0", 19, &0x1000u32.to_le_bytes(), 4, false));
    blob.extend(note(b"Xen\0", 19, &[], 4, false));
    blob.extend(note(b"Xen\0", 18, &[1, 2, 3], 4, false));
    blob.extend(note(b"Xen\0", 19, &[0; 16], 4, false));
    let img = with_notes(&blob, 4);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n[0].known(), KnownNote::XenPhys32Entry(0x1000));
    assert_eq!(
        n[1].known(),
        KnownNote::XenPhys32Reloc {
            align: Some(0x1000),
            min_addr: None,
            max_addr: None
        }
    );
    assert_eq!(
        n[2].known(),
        KnownNote::XenPhys32Reloc {
            align: None,
            min_addr: None,
            max_addr: None
        }
    );
    assert_eq!(n[3].known(), KnownNote::Unknown);
    assert_eq!(n[4].known(), KnownNote::Unknown);

    // A segment that says p_align 8 pads names and descriptors to 8 (the gABI text for 64-bit files).
    let mut blob = note(b"Linux\0", 0x100, b"s\0", 8, false);
    blob.extend(note(b"GNU\0", 3, &build_id, 8, false));
    let img = with_notes(&blob, 8);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].known(), KnownNote::LinuxBuildSalt(b"s"));
    assert_eq!(n[1].known(), KnownNote::GnuBuildId(&build_id));
    // The same blob read as 4-byte aligned does not line up: the second note is not found where it was written.
    let img = with_notes(&blob, 4);
    assert_ne!(
        collect(&img)
            .into_iter()
            .filter_map(Result::ok)
            .map(|n| n.known())
            .collect::<Vec<_>>(),
        n.iter().map(Note::known).collect::<Vec<_>>()
    );

    // The last note may stop short of its padding.
    let mut blob = note(b"GNU\0", 3, &[9; 5], 4, false);
    blob.truncate(blob.len() - 3);
    let img = with_notes(&blob, 4);
    let n = collect(&img);
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].unwrap().desc, &[9; 5]);

    // Big-endian 32-bit: words are read in the file's byte order.
    let blob = note(b"GNU\0", 3, &build_id, 4, true);
    let mut img = elf32_be(
        0,
        &[note_seg(0x100, blob.len() as u64, 4)],
        0x100 + blob.len(),
    );
    img[0x100..].copy_from_slice(&blob);
    let n = collect(&img);
    assert_eq!(n[0].unwrap().known(), KnownNote::GnuBuildId(&build_id));

    // Notes of several PT_NOTE segments are read in program header order, other segments skipped.
    let a = note(b"GNU\0", 3, &[1; 4], 4, false);
    let b = note(b"Linux\0", 0x100, b"\0", 4, false);
    let mut img = elf64(
        0,
        &[
            note_seg(0x300, a.len() as u64, 4),
            load(0x300, 0x1000, 0x1000, 4, 4),
            note_seg(0x300 + a.len() as u64, b.len() as u64, 4),
        ],
        56,
        0x300 + a.len() + b.len(),
    );
    img[0x300..0x300 + a.len()].copy_from_slice(&a);
    img[0x300 + a.len()..].copy_from_slice(&b);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].known(), KnownNote::GnuBuildId(&[1; 4]));
    assert_eq!(n[1].known(), KnownNote::LinuxBuildSalt(b""));

    // No PT_NOTE: no notes.
    let img = elf64(0, &[load(0x100, 0x1000, 0x1000, 0, 0)], 56, 0x200);
    assert!(collect(&img).is_empty());
}

#[test]
fn vmlinux_notes_hostile() {
    // namesz and descsz larger than the segment, in each position.
    for (ns, ds) in [
        (u32::MAX, 0u32),
        (0, u32::MAX),
        (0x1000, 0),
        (4, 0x1000),
        (u32::MAX - 2, u32::MAX - 2),
    ] {
        let mut blob = Vec::new();
        for w in [ns, ds, 3u32] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        blob.extend_from_slice(b"GNU\0");
        let img = with_notes(&blob, 4);
        let r = collect(&img);
        assert_eq!(r.len(), 1, "{ns:#x} {ds:#x}");
        assert_eq!(r[0].as_ref().err(), Some(&Error::OutOfRange));
    }
    // A segment shorter than a note header.
    let img = with_notes(&[1, 2, 3, 4, 5], 4);
    assert_eq!(collect(&img)[0].as_ref().err(), Some(&Error::Truncated));
    // A good note followed by an overrunning one: the first is returned, then one error, then the end.
    let mut blob = note(b"GNU\0", 3, &[1, 2, 3, 4], 4, false);
    for w in [100u32, 0, 1] {
        blob.extend_from_slice(&w.to_le_bytes());
    }
    let img = with_notes(&blob, 4);
    let r = collect(&img);
    assert_eq!(r.len(), 2);
    assert!(r[0].is_ok());
    assert_eq!(r[1].as_ref().err(), Some(&Error::OutOfRange));
    // A note segment outside the image: one error, and the next note segment is still read.
    let good = note(b"GNU\0", 3, &[7; 4], 4, false);
    let mut img = elf64(
        0,
        &[
            note_seg(0x10_0000, 64, 4),
            note_seg(0x300, good.len() as u64, 4),
        ],
        56,
        0x300 + good.len(),
    );
    img[0x300..].copy_from_slice(&good);
    let r = collect(&img);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].as_ref().err(), Some(&Error::OutOfRange));
    assert!(r[1].is_ok());
    // 65535 note segments, all empty: bounded by the table, which was checked against the image.
    let n = 0xffffu16;
    let phdrs: Vec<Phdr> = (0..n).map(|_| note_seg(0, 0, 4)).collect();
    let len = 64 + usize::from(n) * 56;
    let img = elf64(0, &phdrs, 56, len);
    assert_eq!(Vmlinux::parse(&img).unwrap().notes().count(), 0);
}

#[test]
#[ignore = "vmlinux.elf real input: set VMLINUXKIT_REAL_VMLINUX to an inflated x86-64 vmlinux"]
fn vmlinux_real() {
    let data =
        std::fs::read(std::env::var("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX"))
            .unwrap();
    let v = Vmlinux::parse(&data).expect("vmlinux");
    assert!(v.load_segments().count() >= 2);
    let base = v.link_base().expect("link base");
    // x86-64 default: facts-kallsyms section 6, `__START_KERNEL` over `LOAD_PHYSICAL_ADDR`.
    assert_eq!(base.vaddr - base.paddr, 0xffff_ffff_8000_0000);
    let mut kinds = Vec::new();
    for n in v.notes() {
        kinds.push(n.expect("note").known());
    }
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, KnownNote::GnuBuildId(b) if b.len() == 20))
    );
    // This kernel is built without PVH (CONFIG_PVH), so it has Xen notes but no PHYS32_ENTRY (18).
    assert!(v.notes().filter_map(Result::ok).any(|n| n.name == b"Xen"));
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, KnownNote::LinuxBuildSalt(_)))
    );
    println!("{base:?} entry {:#x} notes {kinds:?}", v.entry());
}

#[test]
#[ignore = "vmlinux.base: not built (M4)"]
fn vmlinux_base() {}

#[test]
#[ignore = "vmlinux.sections: not built (M4)"]
fn vmlinux_sections() {}
