//! `ImageBase` and `IMAGE_FILE_RELOCS_STRIPPED`, offsets from the PE format document ("COFF File Header",
//! "Characteristics", "Optional Header Windows-Specific Fields").

use vmlinuxkit::PeImage;

/// A PE with no sections: the optional header at 0x58 has `opt_size` bytes.
fn pe(magic: u16, opt_size: u16, characteristics: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x40;
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x54..0x56].copy_from_slice(&opt_size.to_le_bytes());
    b[0x56..0x58].copy_from_slice(&characteristics.to_le_bytes());
    b[0x58..0x5a].copy_from_slice(&magic.to_le_bytes());
    // Bytes 24..32 of the optional header: distinct, so the offset and width read are both visible.
    b[0x70..0x78].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    b
}

fn base(b: &[u8]) -> Option<u64> {
    PeImage::parse(b).unwrap().image_base()
}

#[test]
fn pe_image_base_width_and_offset() {
    assert_eq!(base(&pe(0x20b, 0x70, 0)), Some(0x0807_0605_0403_0201));
    assert_eq!(base(&pe(0x10b, 0x60, 0)), Some(0x0807_0605));
}

#[test]
fn pe_image_base_outside_the_optional_header() {
    // The bytes are in the file but past `SizeOfOptionalHeader`.
    for magic in [0x10b, 0x20b] {
        assert_eq!(base(&pe(magic, 31, 0)), None);
        assert!(base(&pe(magic, 32, 0)).is_some());
    }
}

#[test]
fn pe_relocs_stripped_is_bit_0() {
    let stripped = |c| {
        PeImage::parse(&pe(0x20b, 0x70, c))
            .unwrap()
            .relocs_stripped()
    };
    assert!(stripped(0x0001));
    assert!(stripped(0x0003));
    assert!(!stripped(0xfffe));
}
