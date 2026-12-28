//! Tests added after a mutation run (`cargo mutants --in-diff`) over the code changed since `086bbbc`: each pins a
//! behaviour a surviving mutant had left unchecked.

#[path = "common/kallsyms.rs"]
#[allow(dead_code)]
mod kemit;

use vmlinuxkit::{Compression, Kallsyms, PayloadScan, PointerSource};

/// The `.lzma` shape check takes a Properties byte up to and including 224, the largest the format names
/// (`lzma-file-format` 1.1.1; `docs/sources.md`).
#[test]
fn lzma_shape_takes_the_largest_properties_byte() {
    // The header of `tests/payload.rs`, `payload_sniff_scan_lzma_shape`, with the Properties byte replaced.
    let mut img = vec![0x55u8; 64];
    img.extend_from_slice(&[224, 0x00, 0x00, 0x80, 0x00]);
    img.extend_from_slice(&[0xff; 8]);
    img.extend_from_slice(&[0; 8]);
    let got: Vec<_> = PayloadScan::new(&img)
        .map(|c| (c.offset, c.format))
        .collect();
    assert_eq!(got, [(64, Compression::Lzma)]);
}

/// Every way rebuilding refuses says why; `NoWidth` had no test of its message.
#[test]
fn rebuild_no_width_says_why() {
    assert_eq!(
        vmlinuxkit::RebuildError::NoWidth.to_string(),
        "the pointer width of the raw image is not known"
    );
}

/// A raw image whose two pointer widths tie and no machine name: when both read the same `relative_base` word, that
/// word is still reported.
#[test]
fn undetermined_width_keeps_the_word_both_widths_read() {
    for pointer in [4, 8] {
        let spec = kemit::Spec {
            encoding: kemit::Encoding::BaseRelative,
            elf: false,
            seqs: false,
            pointer,
            base: 0x10_0000,
            ..kemit::Spec::v7()
        };
        let mut syms = kemit::symbols(700, spec.base, false);
        // Without the name index this is a table from before v6.1, whose names are short.
        for s in &mut syms {
            s.name.truncate(100);
        }
        let b = kemit::build(&spec, &syms);
        let k = Kallsyms::find(&b.image).unwrap();
        let e = k.evidence();
        assert_eq!(e.pointer_bytes, 0, "{pointer}");
        assert_eq!(e.pointer_source, PointerSource::Undetermined);
        assert_eq!(e.relative_base, Some(spec.base), "{pointer}");
    }
}
