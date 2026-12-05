//! The `x86.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::Bz;
use vmlinuxkit::{Error, X86Setup};

fn parse(img: &[u8]) -> X86Setup<'_> {
    X86Setup::parse(img).unwrap()
}

#[test]
fn x86_hdr_fields() {
    let img = Bz {
        loader: 0x07,
        ..Bz::default()
    }
    .build();
    let s = parse(&img);
    assert_eq!(s.protocol, 0x020f);
    assert_eq!(s.setup_sects_raw, 15);
    assert_eq!(s.syssize, Some(0x0001_2345));
    assert_eq!(s.type_of_loader, 7);
    assert_eq!(s.code32_start, 0x0010_0000);
    assert_eq!(s.kernel_alignment, Some(0x0100_0000));
    assert_eq!(s.relocatable, Some(true));
    assert_eq!(s.min_alignment, Some(21));
    assert_eq!(s.cmdline_size, Some(2047));
    assert_eq!(s.hardware_subarch, Some(2));
    assert_eq!(s.payload_offset, Some(0x40));
    assert_eq!(s.payload_length, Some(10));
    assert_eq!(s.pref_address, Some(0x0100_0000));
    assert_eq!(s.init_size, Some(0x0200_0000));
    assert_eq!(s.handover_offset, Some(0x1000));
    assert_eq!(s.kernel_info_offset, Some(0x2000));

    // Each field appears at the protocol version that introduced it, and not before.
    let gates: [(u16, &str); 9] = [
        (0x0204, "syssize"),
        (0x0205, "alignment"),
        (0x0206, "cmdline_size"),
        (0x0207, "hardware_subarch"),
        (0x0208, "payload"),
        (0x020a, "init_size"),
        (0x020b, "handover"),
        (0x020c, "xloadflags"),
        (0x020f, "kernel_info"),
    ];
    for (version, name) in gates {
        let at = parse(common::leak(
            Bz {
                protocol: version,
                ..Bz::default()
            }
            .build(),
        ));
        let before = parse(common::leak(
            Bz {
                protocol: version - 1,
                ..Bz::default()
            }
            .build(),
        ));
        let present = |s: &X86Setup<'_>| match name {
            "syssize" => s.syssize.is_some(),
            "alignment" => s.kernel_alignment.is_some() && s.relocatable.is_some(),
            "cmdline_size" => s.cmdline_size.is_some(),
            "hardware_subarch" => s.hardware_subarch.is_some(),
            "payload" => s.payload_offset.is_some() && s.payload_length.is_some(),
            "init_size" => {
                s.init_size.is_some() && s.pref_address.is_some() && s.min_alignment.is_some()
            }
            "handover" => s.handover_offset.is_some(),
            "xloadflags" => s.xloadflags.is_some(),
            "kernel_info" => s.kernel_info_offset.is_some(),
            _ => unreachable!(),
        };
        assert!(present(&at), "{name} missing at {version:#x}");
        assert!(!present(&before), "{name} present before {version:#x}");
    }

    // The signature is mandatory: both the boot flag and "HdrS".
    let mut bad = Bz::default().build();
    bad[0x1fe] = 0;
    assert_eq!(X86Setup::parse(&bad), Err(Error::BadMagic));
    let mut bad = Bz::default().build();
    bad[0x202] = b'X';
    assert_eq!(X86Setup::parse(&bad), Err(Error::BadMagic));
}

#[test]
fn x86_hdr_setup_sects() {
    for (raw, real) in [
        (0u8, 4usize),
        (1, 1),
        (4, 4),
        (15, 15),
        (31, 31),
        (255, 255),
    ] {
        let img = Bz {
            setup_sects: raw,
            version_ptr: 0,
            ..Bz::default()
        }
        .build();
        let s = parse(&img);
        assert_eq!(s.setup_sects_raw, raw);
        assert_eq!(s.setup_sects() as usize, real, "raw {raw}");
        assert_eq!(s.protected_mode_offset(), (real + 1) * 512, "raw {raw}");
    }
}

#[test]
fn x86_hdr_version_string() {
    let v = b"6.1.0-test (builder@host) #1 SMP";
    let img = Bz::default().build();
    assert_eq!(parse(&img).version_string, Some(&v[..]));

    // A zero pointer means no string.
    let img = Bz {
        version_ptr: 0,
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // The pointer must be below 0x200 * setup_sects: the last byte allowed works, the boundary does not.
    let last: u16 = 15 * 0x200 - 1;
    let img = Bz {
        version_ptr: last,
        version: b"",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, Some(&b""[..]));
    let img = Bz {
        version_ptr: last + 1,
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // With setup_sects 0 the real value 4 sets the bound at 0x800.
    let img = Bz {
        setup_sects: 0,
        version_ptr: 0x7ff,
        version: b"x",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, Some(&b"x"[..]));
    let img = Bz {
        setup_sects: 0,
        version_ptr: 0x800,
        version: b"x",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // A string that is never terminated inside the image, or inside the scan cap, is not returned.
    let mut img = Bz::default().build();
    let start = 0x200 + 0x1c00;
    for b in &mut img[start..] {
        *b = b'a';
    }
    assert_eq!(parse(&img).version_string, None);
}

#[test]
fn x86_hdr_loadflags() {
    let bits = [
        (0x01u8, "loaded_high"),
        (0x02, "kaslr"),
        (0x20, "quiet"),
        (0x40, "keep"),
        (0x80, "heap"),
    ];
    for (mask, name) in bits {
        let img = Bz {
            loadflags: mask,
            ..Bz::default()
        }
        .build();
        let f = parse(&img).loadflags;
        let set = [
            f.loaded_high,
            f.kaslr,
            f.quiet,
            f.keep_segments,
            f.can_use_heap,
        ];
        let expect = bits.iter().map(|(m, _)| *m == mask).collect::<Vec<_>>();
        assert_eq!(set.to_vec(), expect, "{name}");
        assert_eq!(f.raw, mask);
    }
    let img = Bz {
        loadflags: 0x1c,
        ..Bz::default()
    }
    .build();
    let f = parse(&img).loadflags;
    assert!(!f.loaded_high && !f.kaslr && !f.quiet && !f.keep_segments && !f.can_use_heap);

    let xbits = [0x01u16, 0x02, 0x04, 0x08, 0x10];
    for mask in xbits {
        let img = Bz {
            xloadflags: mask,
            ..Bz::default()
        }
        .build();
        let x = parse(&img).xloadflags.unwrap();
        let set = [
            x.kernel_64,
            x.can_be_loaded_above_4g,
            x.efi_handover_32,
            x.efi_handover_64,
            x.efi_kexec,
        ];
        let expect = xbits.iter().map(|m| *m == mask).collect::<Vec<_>>();
        assert_eq!(set.to_vec(), expect, "xloadflags {mask:#x}");
        assert_eq!(x.raw, mask);
    }
}

#[test]
fn x86_hdr_sizes() {
    let img = Bz::default().build();
    let s = parse(&img);
    assert_eq!(s.syssize, Some(0x0001_2345));
    assert_eq!(s.init_size, Some(0x0200_0000));
    assert_eq!(s.pref_address, Some(0x0100_0000));
    assert_eq!(s.kernel_alignment, Some(0x0100_0000));
    assert_eq!(s.min_alignment, Some(21));
    assert_eq!(s.cmdline_size, Some(2047));
}

#[test]
fn x86_hostile() {
    // Every prefix of a full-protocol image either parses or fails with Truncated; none panics.
    let img = Bz::default().build();
    for len in 0..0x270 {
        match X86Setup::parse(&img[..len]) {
            Ok(_) => assert!(len >= 0x26c, "parsed at {len}"),
            Err(e) => assert!(
                matches!(e, Error::Truncated | Error::BadMagic),
                "{e:?} at {len}"
            ),
        }
    }
    // An image whose version claims 2.15 but stops after the 2.14 area is reported truncated.
    assert_eq!(X86Setup::parse(&img[..0x268]), Err(Error::Truncated));
    // Extreme offsets do not overflow or panic.
    let img = Bz {
        payload_offset: 0,
        payload_length: Some(u32::MAX),
        ..Bz::default()
    }
    .build();
    let mut huge = img.clone();
    huge[0x248..0x24c].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse(&huge).payload(&huge), Err(Error::OutOfRange));
    let mut ptr = Bz::default().build();
    ptr[0x20e..0x210].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(parse(&ptr).version_string, None);
}

#[test]
#[ignore = "x86.real: needs a real bzImage; set VMLINUXKIT_REAL_BZIMAGE to its path and run with --ignored"]
fn x86_real() {
    let path = std::env::var("VMLINUXKIT_REAL_BZIMAGE").expect("VMLINUXKIT_REAL_BZIMAGE");
    let data = std::fs::read(path).unwrap();
    let report = vmlinuxkit::identify(&data);
    assert_eq!(report.kind, vmlinuxkit::Kind::X86Boot);
    assert_eq!(report.issue, None);
    let s = report.x86.expect("setup header");
    assert!(s.protocol >= 0x0200);
    let v = s.version_string.expect("version string");
    assert!(v.iter().all(|b| (0x20..0x7f).contains(b)), "printable");
    let p = report.payload.expect("payload");
    assert!(p.offset + p.length <= data.len());
    assert!(matches!(
        p.format,
        vmlinuxkit::PayloadFormat::Compressed(_) | vmlinuxkit::PayloadFormat::Elf
    ));
    if let (Some(pe), Some(x)) = (report.efi_stub, s.xloadflags) {
        assert_eq!(pe.machine == 0x8664, x.kernel_64);
    }
}

#[test]
#[ignore = "x86.hdr.loader: not built (M2); only the raw byte is surfaced"]
fn x86_hdr_loader() {}

#[test]
#[ignore = "x86.pe: not built (M2); only the machine is read; sections need the pekit seam (owner decision D1)"]
fn x86_pe() {}

#[test]
#[ignore = "x86.kernel-info: not built (M2)"]
fn x86_kernel_info() {}
