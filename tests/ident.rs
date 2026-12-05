//! The `ident.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::{Bz, arm64, elf, leak, pe, put};
use vmlinuxkit::{
    Arch, Compression, ElfType, Endian, Error, Kind, PageSize, PayloadFormat, identify,
};

#[test]
fn ident_kind() {
    assert_eq!(identify(&Bz::default().build()).kind, Kind::X86Boot);
    assert_eq!(identify(&arm64(0, 0x1000, 0, 0)).kind, Kind::Arm64Image);
    assert_eq!(identify(&elf(2, 1, 2, 62, 0x1000)).kind, Kind::Elf);
    assert_eq!(identify(&pe(0x8664, 0x40, true)).kind, Kind::Pe);
    assert_eq!(
        identify(&[0x1f, 0x8b, 0x08, 0, 0, 0]).kind,
        Kind::Compressed(Compression::Gzip)
    );
    assert_eq!(identify(&[]).kind, Kind::Unknown);
    assert_eq!(identify(b"hello, world").kind, Kind::Unknown);

    // A bzImage that starts with an EFI stub's "MZ" is still an x86 kernel, not a bare PE.
    let r = identify(leak(
        Bz {
            efi_stub: Some(0x8664),
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.kind, Kind::X86Boot);
    assert!(r.efi_stub.is_some());
}

#[test]
fn ident_report() {
    let img = Bz {
        xloadflags: 0x01,
        efi_stub: Some(0x8664),
        ..Bz::default()
    }
    .build();
    let r = identify(leak(img));
    assert_eq!(r.arch, Some(Arch::X86));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.endian, Some(Endian::Little));
    assert_eq!(r.issue, None);
    let x = r.x86.unwrap();
    assert_eq!(x.protocol, 0x020f);
    assert_eq!(
        x.version_string,
        Some(&b"6.1.0-test (builder@host) #1 SMP"[..])
    );
    assert_eq!(
        r.payload.unwrap().format,
        PayloadFormat::Compressed(Compression::Gzip)
    );

    // 32-bit when the 64-bit entry flag is clear (protocol 2.12 and later).
    let r = identify(leak(
        Bz {
            xloadflags: 0,
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, Some(32));
    // Unknown before 2.12 unless the stub says.
    let r = identify(leak(
        Bz {
            protocol: 0x020b,
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, None);
    // The stub's machine fills the width when the setup header cannot.
    let r = identify(leak(
        Bz {
            protocol: 0x020b,
            efi_stub: Some(0x14c),
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, Some(32));

    // arm64: big-endian flag, page size, load offset rule.
    let r = identify(leak(arm64(0x8_0000, 0x20_0000, 0b1011, 0)));
    assert_eq!(r.arch, Some(Arch::Arm64));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.endian, Some(Endian::Big));
    assert_eq!(r.arm64.unwrap().page_size, PageSize::K4);

    // ELF: architecture, width, order, entry point.
    let r = identify(leak(elf(2, 1, 2, 62, 0xffff_ffff_8100_0000)));
    assert_eq!(r.arch, Some(Arch::X86));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.elf.unwrap().entry, 0xffff_ffff_8100_0000);
}

#[test]
fn ident_x86() {
    // Both marks are needed; the byte at offset 0 is irrelevant.
    let good = Bz::default().build();
    assert_eq!(identify(&good).kind, Kind::X86Boot);
    let mut no_flag = good.clone();
    put(&mut no_flag, 0x1fe, &[0, 0]);
    assert_eq!(identify(&no_flag).kind, Kind::Unknown);
    let mut no_hdrs = good.clone();
    put(&mut no_hdrs, 0x202, b"Hdr?");
    assert_eq!(identify(&no_hdrs).kind, Kind::Unknown);
    // A zImage-style image that begins with real-mode code is detected the same way.
    let mut code = good.clone();
    put(&mut code, 0, &[0xea, 0x05, 0x00, 0xc0, 0x07]);
    assert_eq!(identify(&code).kind, Kind::X86Boot);
}

#[test]
fn ident_pe_front() {
    let cases = [
        (0x8664u16, Arch::X86, Some(64u8)),
        (0x14c, Arch::X86, Some(32)),
        (0xaa64, Arch::Arm64, Some(64)),
        (0x1c4, Arch::Arm, Some(32)),
        (0x5064, Arch::RiscV, Some(64)),
        (0x6264, Arch::LoongArch, Some(64)),
    ];
    for (machine, arch, bits) in cases {
        let r = identify(leak(pe(machine, 0x40, true)));
        assert_eq!(r.kind, Kind::Pe, "{machine:#x}");
        assert_eq!((r.arch, r.bits), (Some(arch), bits), "{machine:#x}");
        assert_eq!(r.efi_stub.unwrap().machine, machine);
    }
    assert_eq!(
        identify(&pe(0x1234, 0x40, true)).arch,
        Some(Arch::Other(0x1234))
    );
    // A wrong PE signature, or a pointer outside the file, leaves an MZ blob unidentified.
    assert_eq!(identify(&pe(0x8664, 0x40, false)).kind, Kind::Unknown);
    assert_eq!(identify(&pe(0x8664, 0xffff_fff0, true)).kind, Kind::Unknown);
    assert_eq!(identify(&pe(0x8664, 0xff, true)).kind, Kind::Unknown);
    // e_lfanew itself is at 0x3c: a different value there is honoured.
    assert_eq!(
        identify(&pe(0x8664, 0x80, true))
            .efi_stub
            .unwrap()
            .pe_offset,
        0x80
    );
}

#[test]
fn ident_arm64() {
    let r = identify(leak(arm64(0, 0x1234, 0b0, 0))).arm64.unwrap();
    assert!(!r.big_endian && !r.placement_anywhere);
    assert_eq!(r.page_size, PageSize::Unspecified);
    for (flags, size) in [
        (0b010, PageSize::K4),
        (0b100, PageSize::K16),
        (0b110, PageSize::K64),
    ] {
        assert_eq!(
            identify(&arm64(0, 1, flags, 0)).arm64.unwrap().page_size,
            size,
            "{flags:#b}"
        );
    }
    assert!(
        identify(&arm64(0, 1, 0b1000, 0))
            .arm64
            .unwrap()
            .placement_anywhere
    );
    assert!(identify(&arm64(0, 1, 0b0001, 0)).arm64.unwrap().big_endian);
    // image_size 0: the documented default load offset is 0x80000, whatever text_offset says.
    assert_eq!(
        identify(&arm64(0x1234, 0, 0, 0))
            .arm64
            .unwrap()
            .effective_text_offset(),
        0x8_0000
    );
    assert_eq!(
        identify(&arm64(0x1234, 5, 0, 0))
            .arm64
            .unwrap()
            .effective_text_offset(),
        0x1234
    );
    // The word at 0x3c is the PE header offset; an EFI "MZ" image is still an Image.
    let mut efi = arm64(0, 0x1000, 0, 0x40);
    put(&mut efi, 0, b"MZ");
    efi.resize(0x100, 0);
    put(&mut efi, 0x40, b"PE\0\0");
    put(&mut efi, 0x44, &0xaa64u16.to_le_bytes());
    let r = identify(leak(efi));
    assert_eq!(r.kind, Kind::Arm64Image);
    assert_eq!(r.arm64.unwrap().pe_offset, 0x40);
    assert_eq!(r.efi_stub.unwrap().machine, 0xaa64);
    // Wrong magic is not arm64.
    let mut bad = arm64(0, 1, 0, 0);
    bad[0x38] = b'X';
    assert_eq!(identify(&bad).kind, Kind::Unknown);
}

#[test]
fn ident_elf() {
    let r = identify(leak(elf(2, 1, 2, 62, 0xffff_ffff_8100_0000)));
    let h = r.elf.unwrap();
    assert_eq!(
        (h.bits, h.endian, h.file_type, h.machine),
        (64, Endian::Little, ElfType::Executable, 62)
    );
    assert_eq!(h.entry, 0xffff_ffff_8100_0000);

    let h = identify(&elf(1, 2, 3, 40, 0x8000)).elf.unwrap();
    assert_eq!(
        (h.bits, h.endian, h.file_type, h.machine, h.entry),
        (32, Endian::Big, ElfType::Dynamic, 40, 0x8000)
    );
    assert_eq!(identify(&elf(1, 2, 3, 40, 0x8000)).arch, Some(Arch::Arm));

    for (m, a) in [
        (3u16, Arch::X86),
        (183, Arch::Arm64),
        (243, Arch::RiscV),
        (999, Arch::Other(999)),
    ] {
        assert_eq!(identify(&elf(2, 1, 2, m, 0)).arch, Some(a), "machine {m}");
    }
    assert_eq!(
        identify(&elf(2, 1, 1, 62, 0)).elf.unwrap().file_type,
        ElfType::Relocatable
    );
    assert_eq!(
        identify(&elf(2, 1, 9, 62, 0)).elf.unwrap().file_type,
        ElfType::Other(9)
    );

    // Invalid class or data encoding: still an ELF by magic, with the reason recorded.
    for (class, data) in [(0, 1), (3, 1), (2, 0), (2, 3)] {
        let r = identify(leak(elf(class, data, 2, 62, 0)));
        assert_eq!(r.kind, Kind::Elf);
        assert_eq!(r.issue, Some(Error::BadMagic));
        assert!(r.elf.is_none());
    }
    // Magic only: truncated.
    let r = identify(b"\x7fELF\x02\x01");
    assert_eq!(r.kind, Kind::Elf);
    assert_eq!(r.issue, Some(Error::Truncated));
}

#[test]
fn ident_wrapper() {
    let cases: [(&[u8], Compression); 7] = [
        (&[0x1f, 0x8b, 0x08, 0x00], Compression::Gzip),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00, 1], Compression::Xz),
        (b"BZh9", Compression::Bzip2),
        (&[0x5d, 0, 0, 0, 1], Compression::Lzma),
        (&[0x89, 0x4c, 0x5a, 0x4f], Compression::Lzo),
        (&[0x02, 0x21, 0x4c, 0x18, 0], Compression::Lz4),
        (&[0x28, 0xb5, 0x2f, 0xfd, 0], Compression::Zstd),
    ];
    for (bytes, c) in cases {
        assert_eq!(identify(bytes).kind, Kind::Compressed(c), "{c:?}");
    }
    // Two bytes are not enough at the start of a file: these are accidents, not wrappers.
    assert_eq!(identify(&[0x1f, 0x8b]).kind, Kind::Unknown);
    assert_eq!(identify(&[0x1f, 0x8b, 0x09]).kind, Kind::Unknown);
    assert_eq!(identify(b"BZ").kind, Kind::Unknown);
    assert_eq!(identify(&[0x5d, 0x00, 0x00]).kind, Kind::Unknown);
}

#[test]
fn ident_hostile() {
    let images = [
        Bz {
            efi_stub: Some(0x8664),
            ..Bz::default()
        }
        .build(),
        arm64(0, 0x1000, 0b1011, 0x40),
        elf(2, 1, 2, 62, 1),
        pe(0xaa64, 0x40, true),
    ];
    for img in &images {
        for len in 0..img.len().min(0x400) {
            let _ = identify(&img[..len]);
        }
    }
    // Hostile pointers: e_lfanew at the top of the range and the largest payload fields.
    let mut b = pe(0x8664, 0x40, true);
    put(&mut b, 0x3c, &u32::MAX.to_le_bytes());
    assert_eq!(identify(&b).kind, Kind::Unknown);
    let mut b = Bz::default().build();
    put(&mut b, 0x248, &u32::MAX.to_le_bytes());
    put(&mut b, 0x24c, &u32::MAX.to_le_bytes());
    let r = identify(leak(b));
    assert_eq!(r.kind, Kind::X86Boot);
    assert_eq!(r.issue, Some(Error::OutOfRange));
    assert!(r.payload.is_none());
    // A truncated setup header keeps the kind and records why it stopped.
    let b = Bz::default().build();
    let r = identify(&b[..0x260]);
    assert_eq!(r.kind, Kind::X86Boot);
    assert_eq!(r.issue, Some(Error::Truncated));
}

#[test]
#[ignore = "ident.real: needs real inputs R1 to R6; set VMLINUXKIT_REAL_BZIMAGE to a real bzImage and run x86_real with --ignored"]
fn ident_real() {}

#[test]
#[ignore = "ident.riscv: not built (M1)"]
fn ident_riscv() {}

#[test]
#[ignore = "ident.arm-zimage: not built (M1); blocked on confirming the magic (row arm.zimage.magic)"]
fn ident_arm_zimage() {}

// `ident.uimage` is built: its test lives in `tests/uimage.rs` beside the uImage fixture.

#[test]
#[ignore = "ident.fdt-fit: not built (M1)"]
fn ident_fdt_fit() {}

#[test]
#[ignore = "ident.zboot: not built (M1); blocked on a source (docs/sources.md)"]
fn ident_zboot() {}

#[test]
#[ignore = "ident.other-arch: not built (M1); blocked on a source (docs/sources.md)"]
fn ident_other_arch() {}
