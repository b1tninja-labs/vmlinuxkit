//! The `uimage.*` rows of `ROADMAP.md`. The image below was emitted independently with Python's
//! `struct` and `zlib` from the field table of U-Boot `include/image.h` (v2025.10), not by this crate.

use vmlinuxkit::{
    Arch, Compression, Error, Kind, UIMAGE_HEADER_LEN, UIMAGE_MAX_PARTS, UImageHeader, identify,
    uimage_arch_name, uimage_comp_name, uimage_os_name, uimage_type_name,
};

const DATA: &[u8] = b"KERNELDATA!";
const HCRC: u32 = 0xd25d_0ebe;
const DCRC: u32 = 0xa802_e3e2;

/// magic, hcrc, time 0x5f000000, size 11, load = entry = 0x80008000, dcrc, os 5 (linux), arch 22
/// (arm64), type 2 (kernel), comp 1 (gzip), name "Linux-6.1-test", then the data.
fn image() -> Vec<u8> {
    let mut b = Vec::new();
    for v in [
        0x2705_1956,
        HCRC,
        0x5f00_0000,
        11, // DATA.len()
        0x8000_8000,
        0x8000_8000,
        DCRC,
    ] {
        b.extend_from_slice(&v.to_be_bytes());
    }
    b.extend_from_slice(&[5, 22, 2, 1]);
    let mut name = [0u8; 32];
    name[..14].copy_from_slice(b"Linux-6.1-test");
    b.extend_from_slice(&name);
    assert_eq!(b.len(), UIMAGE_HEADER_LEN);
    b.extend_from_slice(DATA);
    b
}

#[test]
fn uimage_header() {
    let b = image();
    let h = UImageHeader::parse(&b).unwrap();
    assert_eq!(h.header_crc, HCRC);
    assert_eq!(h.time, 0x5f00_0000);
    assert_eq!(h.size, 11);
    assert_eq!((h.load, h.entry), (0x8000_8000, 0x8000_8000));
    assert_eq!(h.data_crc, DCRC);
    assert_eq!((h.os, h.arch, h.image_type, h.comp), (5, 22, 2, 1));
    assert_eq!(h.name(), b"Linux-6.1-test");
    assert_eq!(h.data(&b).unwrap(), DATA);
    assert!(h.header_crc_valid(&b));
    assert!(h.data_crc_valid(&b));

    // The CRC checks fail when the covered bytes change: a header byte (here the load address, and
    // the name), and a data byte.
    for at in [16, 40] {
        let mut x = b.clone();
        x[at] ^= 1;
        let hx = UImageHeader::parse(&x).unwrap();
        assert!(!hx.header_crc_valid(&x), "header byte {at}");
        assert!(hx.data_crc_valid(&x));
    }
    let mut x = b.clone();
    x[UIMAGE_HEADER_LEN + 3] ^= 1;
    assert!(!h.data_crc_valid(&x));
    assert!(h.header_crc_valid(&x));

    // The CRC is taken with ih_hcrc zeroed, not as stored: a header whose stored CRC is zero
    // checks against the CRC of the zeroed header, which is the stored value in `b`.
    let mut z = b.clone();
    z[4..8].copy_from_slice(&[0; 4]);
    let hz = UImageHeader::parse(&z).unwrap();
    assert!(!hz.header_crc_valid(&z));
    assert!(h.header_crc_valid(&z));

    // A name with no terminator uses all 32 bytes.
    let mut full = b.clone();
    full[32..64].copy_from_slice(&[b'n'; 32]);
    assert_eq!(UImageHeader::parse(&full).unwrap().name(), &[b'n'; 32][..]);
}

#[test]
fn uimage_header_hostile() {
    let b = image();
    // Every prefix: the header needs all 64 bytes; the data checks never panic.
    for n in 0..b.len() {
        let r = UImageHeader::parse(&b[..n]);
        if n < UIMAGE_HEADER_LEN {
            assert!(r.is_err(), "{n}");
        } else {
            let h = r.unwrap();
            assert_eq!(h.data(&b[..n]).is_ok(), n == b.len());
            assert!(!h.data_crc_valid(&b[..n]) || n == b.len());
        }
    }
    assert_eq!(UImageHeader::parse(&b[..3]), Err(Error::Truncated));
    assert_eq!(
        UImageHeader::parse(&b[..10]).map(|_| ()),
        Err(Error::Truncated)
    );
    let mut x = b.clone();
    x[0] ^= 1;
    assert_eq!(UImageHeader::parse(&x), Err(Error::BadMagic));
    // A little-endian magic is not the magic.
    x[..4].copy_from_slice(&0x2705_1956u32.to_le_bytes());
    assert_eq!(UImageHeader::parse(&x), Err(Error::BadMagic));
    // ih_size larger than the slice, including the maximum.
    for size in [12u32, 0x8000_0000, u32::MAX] {
        let mut y = b.clone();
        y[12..16].copy_from_slice(&size.to_be_bytes());
        let h = UImageHeader::parse(&y).unwrap();
        assert_eq!(h.data(&y), Err(Error::OutOfRange));
        assert!(!h.data_crc_valid(&y));
    }
    // A header whose size is zero has empty data, and the CRC of nothing is 0.
    let mut y = b[..UIMAGE_HEADER_LEN].to_vec();
    y[12..16].copy_from_slice(&[0; 4]);
    y[24..28].copy_from_slice(&[0; 4]);
    let h = UImageHeader::parse(&y).unwrap();
    assert_eq!(h.data(&y).unwrap(), b"");
    assert!(h.data_crc_valid(&y));
}

#[test]
fn uimage_codes() {
    // Spot values at the start, middle and end of each table, typed from include/image.h.
    assert_eq!(uimage_os_name(0), Some("invalid"));
    assert_eq!(uimage_os_name(5), Some("linux"));
    assert_eq!(uimage_os_name(17), Some("u-boot"));
    assert_eq!(uimage_os_name(25), Some("arm-trusted-firmware"));
    assert_eq!(uimage_os_name(29), Some("elf"));
    assert_eq!(uimage_os_name(30), None);
    assert_eq!(uimage_arch_name(2), Some("arm"));
    assert_eq!(uimage_arch_name(3), Some("i386"));
    assert_eq!(uimage_arch_name(7), Some("ppc"));
    assert_eq!(uimage_arch_name(22), Some("arm64"));
    assert_eq!(uimage_arch_name(24), Some("x86_64"));
    assert_eq!(uimage_arch_name(26), Some("riscv"));
    assert_eq!(uimage_arch_name(27), None);
    assert_eq!(uimage_type_name(2), Some("kernel"));
    assert_eq!(uimage_type_name(4), Some("multi"));
    assert_eq!(uimage_type_name(8), Some("flat_dt"));
    assert_eq!(uimage_type_name(14), Some("kernel_noload"));
    assert_eq!(uimage_type_name(20), Some("x86_setup"));
    assert_eq!(uimage_type_name(22), Some("loadable"));
    assert_eq!(uimage_type_name(31), Some("tee"));
    assert_eq!(uimage_type_name(46), Some("stm32image_v2"));
    assert_eq!(uimage_type_name(47), Some("amlimage"));
    assert_eq!(uimage_type_name(48), None);
    for (code, name) in [
        (0, "none"),
        (1, "gzip"),
        (2, "bzip2"),
        (3, "lzma"),
        (4, "lzo"),
        (5, "lz4"),
        (6, "zstd"),
    ] {
        assert_eq!(uimage_comp_name(code), Some(name));
    }
    assert_eq!(uimage_comp_name(7), None);
    // No code is skipped or repeated: every code up to the last one has a name.
    assert!((0..=29).all(|c| uimage_os_name(c).is_some()));
    assert!((0..=26).all(|c| uimage_arch_name(c).is_some()));
    assert!((0..=47).all(|c| uimage_type_name(c).is_some()));

    // Unknown codes are surfaced as the number, not an error.
    let mut b = image();
    b[28..32].copy_from_slice(&[200, 201, 202, 203]);
    let h = UImageHeader::parse(&b).unwrap();
    assert_eq!((h.os, h.arch, h.image_type, h.comp), (200, 201, 202, 203));
    assert_eq!(h.os_name(), None);
    assert_eq!(h.arch_name(), None);
    assert_eq!(h.type_name(), None);
    assert_eq!(h.comp_name(), None);
    assert_eq!(h.compression(), None);

    let h = UImageHeader::parse(&image()).unwrap();
    assert_eq!(h.os_name(), Some("linux"));
    assert_eq!(h.arch_name(), Some("arm64"));
    assert_eq!(h.type_name(), Some("kernel"));
    assert_eq!(h.comp_name(), Some("gzip"));
    assert_eq!(h.compression(), Some(Compression::Gzip));
}

#[test]
fn ident_uimage() {
    let b = image();
    let r = identify(&b);
    assert_eq!(r.kind, Kind::UImage);
    assert_eq!(r.arch, Some(Arch::Arm64));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.issue, None);
    assert_eq!(r.uimage.unwrap().name(), b"Linux-6.1-test");
    // Other architecture codes.
    for (code, arch, bits) in [
        (2, Some(Arch::Arm), Some(32)),
        (3, Some(Arch::X86), Some(32)),
        (24, Some(Arch::X86), Some(64)),
        (26, Some(Arch::RiscV), None),
        (5, None, None),
    ] {
        let mut x = b.clone();
        x[29] = code;
        let r = identify(&x);
        assert_eq!((r.arch, r.bits), (arch, bits), "arch code {code}");
    }
    // Magic but a cut header: the kind stays, the reason is recorded.
    let r = identify(&b[..40]);
    assert_eq!(r.kind, Kind::UImage);
    assert_eq!(r.issue, Some(Error::Truncated));
    assert!(r.uimage.is_none());
    // Not a uImage: a wrong magic, and a short prefix of the magic.
    let mut x = b.clone();
    x[3] ^= 1;
    assert_eq!(identify(&x).kind, Kind::Unknown);
    assert_eq!(identify(&b[..3]).kind, Kind::Unknown);
}

/// A multi-file image from the comment on multi-file images in `include/image.h` and `mkimage`'s
/// `copy_datafile`: the sizes big-endian, a zero, then the files, each but the last padded to 4 bytes.
fn multi(files: &[&[u8]]) -> Vec<u8> {
    let mut data = Vec::new();
    for f in files {
        data.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
    }
    data.extend_from_slice(&[0; 4]);
    for (i, f) in files.iter().enumerate() {
        data.extend_from_slice(f);
        if i + 1 < files.len() {
            data.resize(data.len().next_multiple_of(4), 0);
        }
    }
    wrap(4, &data)
}

fn wrap(image_type: u8, data: &[u8]) -> Vec<u8> {
    let mut b = image();
    b.truncate(UIMAGE_HEADER_LEN);
    b[12..16].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    b[30] = image_type;
    b.extend_from_slice(data);
    b
}

fn parts(b: &[u8]) -> Result<Vec<(usize, Vec<u8>)>, Error> {
    let m = UImageHeader::parse(b).unwrap().multi(b)?.expect("multi");
    let v: Vec<_> = m.parts().map(|p| (p.offset, p.data.to_vec())).collect();
    assert_eq!(v.len(), m.len());
    assert_eq!(v.is_empty(), m.is_empty());
    Ok(v)
}

#[test]
fn uimage_multi() {
    let b = multi(&[b"KERNEL", b"RAMD", b"DTB"]);
    // 64 header bytes and a 16-byte list; "KERNEL" is padded to 8.
    assert_eq!(
        parts(&b),
        Ok(vec![
            (80, b"KERNEL".to_vec()),
            (88, b"RAMD".to_vec()),
            (92, b"DTB".to_vec()),
        ])
    );
    assert_eq!(&b[88..92], b"RAMD");
    assert_eq!(parts(&multi(&[b"x"])), Ok(vec![(72, b"x".to_vec())]));
    assert_eq!(parts(&multi(&[])), Ok(vec![]));
    // Only type 4 has a size list.
    let kernel = wrap(2, b"\0\0\0\x01\0\0\0\0k");
    assert_eq!(
        UImageHeader::parse(&kernel).unwrap().multi(&kernel),
        Ok(None)
    );
}

#[test]
fn uimage_multi_hostile() {
    let good = multi(&[b"KERNEL", b"RAMDISK"]);
    // `ih_size` past the end of the file.
    assert_eq!(parts(&good[..good.len() - 1]), Err(Error::OutOfRange));
    let size = |sizes: &[u32], tail: &[u8]| {
        let mut data: Vec<u8> = sizes.iter().flat_map(|s| s.to_be_bytes()).collect();
        data.extend_from_slice(tail);
        wrap(4, &data)
    };
    // No terminating zero inside the data, even when the file goes on with one.
    let mut open = size(&[1], b"");
    open.extend_from_slice(&[0; 8]);
    assert_eq!(parts(&open), Err(Error::OutOfRange));
    assert_eq!(parts(&wrap(4, b"")), Err(Error::OutOfRange));
    // A part longer than what is left, by one byte and by 4 GiB.
    assert_eq!(parts(&size(&[4, 0], b"abc")), Err(Error::OutOfRange));
    assert_eq!(parts(&size(&[u32::MAX, 0], b"abc")), Err(Error::OutOfRange));
    // The second part starts after the padding, which has to be there.
    assert_eq!(parts(&size(&[1, 1, 0], b"ab")), Err(Error::OutOfRange));
    let many = |n: usize| size(&[vec![4u32; n], vec![0]].concat(), &vec![7; 4 * n]);
    assert_eq!(
        parts(&many(UIMAGE_MAX_PARTS)).map(|v| v.len()),
        Ok(UIMAGE_MAX_PARTS)
    );
    assert_eq!(parts(&many(UIMAGE_MAX_PARTS + 1)), Err(Error::OutOfRange));
}
