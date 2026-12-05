//! The `payload.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::Bz;
use vmlinuxkit::{Compression, Error, PayloadFormat, X86Setup, sniff_payload};

#[test]
fn payload_locate() {
    // Protected-mode code starts at (15 + 1) * 512; the payload is payload_offset bytes after it.
    let img = Bz {
        payload_offset: 0x40,
        ..Bz::default()
    }
    .build();
    let setup = X86Setup::parse(&img).unwrap();
    let p = setup.payload(&img).unwrap().unwrap();
    assert_eq!(p.offset, 16 * 512 + 0x40);
    assert_eq!(p.length, 10);
    assert_eq!(p.format, PayloadFormat::Compressed(Compression::Gzip));
    assert_eq!(&img[p.offset..p.offset + 2], &[0x1f, 0x8b]);

    // setup_sects 0 means 4: the base moves to 5 * 512.
    let img = Bz {
        setup_sects: 0,
        payload_offset: 0x10,
        ..Bz::default()
    }
    .build();
    let p = X86Setup::parse(&img)
        .unwrap()
        .payload(&img)
        .unwrap()
        .unwrap();
    assert_eq!(p.offset, 5 * 512 + 0x10);

    // A zero payload_offset means "no payload recorded".
    let img = Bz {
        payload_offset: 0,
        ..Bz::default()
    }
    .build();
    assert_eq!(X86Setup::parse(&img).unwrap().payload(&img), Ok(None));

    // Before protocol 2.08 the fields do not exist.
    let img = Bz {
        protocol: 0x0207,
        ..Bz::default()
    }
    .build();
    assert_eq!(X86Setup::parse(&img).unwrap().payload(&img), Ok(None));

    // A length that runs past the file is an error, never a panic or an allocation.
    for len in [11u32, 0x7fff_ffff, u32::MAX] {
        let img = Bz {
            payload_length: Some(len),
            ..Bz::default()
        }
        .build();
        assert_eq!(
            X86Setup::parse(&img).unwrap().payload(&img),
            Err(Error::OutOfRange),
            "len {len}"
        );
    }
    // Exactly to the end of the file is fine.
    let img = Bz {
        payload_length: Some(10),
        ..Bz::default()
    }
    .build();
    assert!(
        X86Setup::parse(&img)
            .unwrap()
            .payload(&img)
            .unwrap()
            .is_some()
    );
}

#[test]
fn payload_sniff() {
    let cases: [(&[u8], PayloadFormat); 9] = [
        (
            &[0x1f, 0x8b, 0],
            PayloadFormat::Compressed(Compression::Gzip),
        ),
        (
            &[0x1f, 0x9e, 0],
            PayloadFormat::Compressed(Compression::Gzip),
        ),
        (
            &[0x42, 0x5a, b'h'],
            PayloadFormat::Compressed(Compression::Bzip2),
        ),
        (
            &[0x5d, 0x00, 0],
            PayloadFormat::Compressed(Compression::Lzma),
        ),
        (
            &[0xfd, 0x37, 0x7a],
            PayloadFormat::Compressed(Compression::Xz),
        ),
        (
            &[0x89, 0x4c, 0x5a],
            PayloadFormat::Compressed(Compression::Lzo),
        ),
        (
            &[0x02, 0x21, 0x4c],
            PayloadFormat::Compressed(Compression::Lz4),
        ),
        (
            &[0x28, 0xb5, 0x2f],
            PayloadFormat::Compressed(Compression::Zstd),
        ),
        (b"\x7fELF\x02", PayloadFormat::Elf),
    ];
    for (bytes, want) in cases {
        assert_eq!(sniff_payload(bytes), want, "{bytes:02x?}");
    }
    assert_eq!(sniff_payload(&[]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x1f]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x00, 0x00]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x1f, 0x8c]), PayloadFormat::Unknown);
}

#[test]
#[ignore = "payload.sniff-scan: not built (M3); a search, validated by decompressing (real input R1, R2, R3)"]
fn payload_sniff_scan() {}

#[test]
#[ignore = "payload.gzip-header: not built (M3)"]
fn payload_gzip_header() {}

#[test]
#[ignore = "payload.crc32: not built (M3)"]
fn payload_crc32() {}

#[test]
#[ignore = "payload.arm-tail: not built (M3)"]
fn payload_arm_tail() {}

#[test]
#[ignore = "payload.decompress-seam: not built (M3)"]
fn payload_decompress_seam() {}

#[test]
#[ignore = "payload.validate: not built (M3)"]
fn payload_validate() {}

#[test]
#[ignore = "payload.frame.zstd: not built (M3)"]
fn payload_frame_zstd() {}

#[test]
#[ignore = "payload.frame.others: not built (M3); blocked on a source (docs/sources.md)"]
fn payload_frame_others() {}
