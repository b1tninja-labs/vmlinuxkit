//! The `payload.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::Bz;
use vmlinuxkit::{
    Compression, Crc32, Error, GzipHeader, GzipMember, GzipTrailer, PayloadFormat, X86Setup, crc32,
    sniff_payload,
};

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

/// A gzip member with every optional part, emitted independently with Python's `zlib` (header typed
/// from RFC 1952 section 2.3, DEFLATE body and trailer from `zlib`): FLG 0x1e (FHCRC, FEXTRA, FNAME,
/// FCOMMENT), MTIME 0x12345678, XFL 2, OS 3, one empty "Ab" subfield, the name "k.bin", the comment
/// "hi", CRC-16 0xd521.
fn gzip_member() -> Vec<u8> {
    let mut m = vec![0x1f, 0x8b, 8, 0x1e, 0x78, 0x56, 0x34, 0x12, 2, 3];
    m.extend_from_slice(&[4, 0, b'A', b'b', 0, 0]);
    m.extend_from_slice(b"k.bin\0hi\0");
    m.extend_from_slice(&[0x21, 0xd5]);
    m.extend_from_slice(&[
        0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x4e, 0x2d, 0xca, 0x4b, 0xcd, 0x01, 0x00,
    ]);
    m.extend_from_slice(&0x2fe2_c02eu32.to_le_bytes());
    m.extend_from_slice(&12u32.to_le_bytes());
    m
}

#[test]
fn payload_gzip_header() {
    let m = gzip_member();
    let g = GzipMember::parse(&m).unwrap();
    let h = g.header;
    assert_eq!(h.flags, 0x1e);
    assert!(!h.is_text());
    assert_eq!(h.mtime, 0x1234_5678);
    assert_eq!((h.xfl, h.os), (2, 3));
    assert_eq!(h.extra, Some(&[b'A', b'b', 0, 0][..]));
    assert_eq!(h.name, Some(&b"k.bin"[..]));
    assert_eq!(h.comment, Some(&b"hi"[..]));
    assert_eq!(h.header_crc16, Some(0xd521));
    assert_eq!(h.header_crc_ok, Some(true));
    assert_eq!(h.data_offset, 10 + 6 + 6 + 3 + 2);
    assert_eq!(g.trailer.crc32, 0x2fe2_c02e);
    assert_eq!(g.trailer.isize, 12);
    assert_eq!(g.deflate_data(&m).unwrap().len(), 14);
    assert!(g.trailer.verify(b"hello kernel"));
    assert!(!g.trailer.verify(b"hello kernel!"));
    assert!(!g.trailer.verify(b"hello kernex"));

    // A corrupted header byte is caught by the header CRC-16, not by the parser.
    let mut bad = m.clone();
    bad[8] ^= 1;
    assert_eq!(
        GzipMember::parse(&bad).unwrap().header.header_crc_ok,
        Some(false)
    );

    // A plain header: no optional parts.
    let mut plain = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    plain.extend_from_slice(&[0x03, 0x00]);
    plain.extend_from_slice(&[0; 8]);
    let g = GzipMember::parse(&plain).unwrap();
    assert_eq!(g.header.data_offset, 10);
    assert_eq!(g.header.extra, None);
    assert_eq!(g.header.name, None);
    assert_eq!(g.header.header_crc_ok, None);
    plain[3] = 1;
    assert!(GzipHeader::parse(&plain).unwrap().is_text());
}

#[test]
fn payload_gzip_header_hostile() {
    let m = gzip_member();
    // Every prefix either parses to something self-consistent or errors; none panics.
    for n in 0..m.len() {
        if let Ok(g) = GzipMember::parse(&m[..n]) {
            assert!(g.header.data_offset <= n - 8);
        }
    }
    assert_eq!(GzipHeader::parse(&m[..9]), Err(Error::Truncated));
    // Bad ID, bad method, reserved flag bits.
    for (i, v) in [(0, 0x1e), (1, 0x8c), (2, 7), (3, 0x20), (3, 0x80)] {
        let mut b = m.clone();
        b[i] = v;
        assert_eq!(GzipHeader::parse(&b), Err(Error::BadMagic), "byte {i}");
    }
    // XLEN longer than the slice, and unterminated name and comment strings.
    let mut b = vec![0x1f, 0x8b, 8, 4, 0, 0, 0, 0, 0, 3, 0xff, 0xff, 1, 2];
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    b = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3, b'a', b'b'];
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    b[3] = 16;
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    // A header with no room left for the 8-byte trailer.
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    b.extend_from_slice(&[0; 7]);
    assert_eq!(GzipMember::parse(&b), Err(Error::Truncated));
    assert_eq!(GzipTrailer::parse_end(&[0; 7]), Err(Error::Truncated));
    // deflate_data refuses a slice that is not the one parsed.
    let g = GzipMember::parse(&m).unwrap();
    assert_eq!(g.deflate_data(&m[..20]), Err(Error::OutOfRange));
}

#[test]
fn payload_crc32() {
    // Vectors computed with Python's zlib.crc32, which is the algorithm of RFC 1952 section 8;
    // "123456789" is the standard check value of CRC-32/ISO-HDLC.
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"a"), 0xe8b7_be43);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(
        crc32(b"The quick brown fox jumps over the lazy dog"),
        0x414f_a339
    );
    assert_eq!(crc32(&[0u8; 32]), 0x190a_55ad);
    // Incremental use agrees with the one-shot form at every split point.
    let msg = b"The quick brown fox jumps over the lazy dog";
    for cut in 0..=msg.len() {
        let mut c = Crc32::new();
        c.update(&msg[..cut]);
        assert_eq!(c.finish(), crc32(&msg[..cut]));
        c.update(&msg[cut..]);
        assert_eq!(c.finish(), 0x414f_a339, "split at {cut}");
    }
    assert_eq!(Crc32::default(), Crc32::new());
}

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
