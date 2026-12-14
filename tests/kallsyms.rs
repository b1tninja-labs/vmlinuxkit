//! Tests for the `kallsyms` rows of `ROADMAP.md`. The images come from `tests/common/kallsyms.rs`, an
//! emitter written from the descriptions, never from the search code. The ignored tests at the end read a
//! real `vmlinux` and, where there is one, the `System.map` of its build.

#[path = "common/kallsyms.rs"]
mod emit;

use emit::{Built, Encoding, Order, Spec, Sym, build, symbols, symbols_for};
use vmlinuxkit::AddressEncoding as E;
use vmlinuxkit::{
    AddressEncoding, Endian, Kallsyms, KallsymsError, Layout, Mapping, SeqsCheck, identify,
};

fn found(b: &Built) -> Kallsyms<'_> {
    Kallsyms::find(&b.image).expect("a table")
}

fn listed(k: &Kallsyms<'_>) -> Vec<Sym> {
    k.symbols()
        .map(|s| Sym {
            addr: s.address,
            kind: u8::try_from(s.kind).unwrap(),
            name: s.name.to_string(),
        })
        .collect()
}

fn v7() -> Built {
    let spec = Spec::v7();
    build(&spec, &symbols_for(&spec))
}

/// Every layout variant the descriptions give, with a name for the failure message.
#[allow(clippy::too_many_lines)]
fn variants() -> Vec<(&'static str, Spec, AddressEncoding)> {
    let v7 = Spec::v7();
    // v6.4 to v6.19 and before: `.balign 8` on 64-bit.
    let v6 = Spec { align: 8, ..v7 };
    let old = Spec {
        order: Order::AddressesFirst,
        ..v6
    };
    let v32 = Spec {
        pointer: 4,
        align: 4,
        base: 0xc100_0000,
        ..v6
    };
    let based = |s: Spec| Spec {
        encoding: Encoding::BaseRelative,
        ..s
    };
    let percpu = |s: Spec| Spec {
        encoding: Encoding::Percpu,
        ..s
    };
    let absolute = |s: Spec| Spec {
        encoding: Encoding::Absolute,
        ..s
    };
    vec![
        ("v7.0 64-bit", v7, E::PlaceRelative),
        (
            "v7.0 32-bit relocatable",
            Spec {
                pointer: 4,
                base: 0xc100_0000,
                ..v7
            },
            E::PlaceRelative,
        ),
        (
            "v7.0 32-bit fixed",
            Spec {
                pointer: 4,
                base: 0xc100_0000,
                encoding: Encoding::Absolute32,
                ..v7
            },
            E::Absolute32,
        ),
        ("v6.15", based(v6), E::BaseRelative),
        ("v6.4 per-CPU", percpu(v6), E::BaseRelativePercpu),
        ("v6.4 absolute", absolute(v6), E::Absolute),
        ("v6.2 base", based(old), E::BaseRelative),
        ("v6.2 per-CPU", percpu(old), E::BaseRelativePercpu),
        (
            "v4.20 per-CPU",
            Spec {
                seqs: false,
                ..percpu(old)
            },
            E::BaseRelativePercpu,
        ),
        (
            "v4.20 base",
            Spec {
                seqs: false,
                ..based(old)
            },
            E::BaseRelative,
        ),
        (
            "v4.20 absolute",
            Spec {
                seqs: false,
                ..absolute(old)
            },
            E::Absolute,
        ),
        (
            "v4.5 to v4.19, pointer-width count and markers",
            Spec {
                seqs: false,
                count: 8,
                ..absolute(old)
            },
            E::Absolute,
        ),
        (
            "v4.6 base, pointer-width count",
            Spec {
                seqs: false,
                count: 8,
                ..based(old)
            },
            E::BaseRelative,
        ),
        ("v6.15 32-bit", based(v32), E::BaseRelative),
        (
            "v4.20 32-bit ARM `.align 4`",
            Spec {
                order: Order::AddressesFirst,
                seqs: false,
                align: 16,
                ..based(v32)
            },
            E::BaseRelative,
        ),
        (
            "v6.15 big-endian 64-bit",
            Spec {
                big_endian: true,
                ..based(v6)
            },
            E::BaseRelative,
        ),
        (
            "v4.20 big-endian 32-bit",
            Spec {
                order: Order::AddressesFirst,
                seqs: false,
                big_endian: true,
                ..absolute(v32)
            },
            E::Absolute,
        ),
    ]
}

fn check(name: &str, b: &Built, k: &Kallsyms<'_>) {
    let t = k.table_offsets();
    assert_eq!(t.num_syms, b.num_syms, "{name}: num_syms");
    assert_eq!(t.names, b.names, "{name}: names");
    assert_eq!(t.markers, b.markers, "{name}: markers");
    assert_eq!(t.token_table, b.token_table, "{name}: token_table");
    assert_eq!(t.token_index, b.token_index, "{name}: token_index");
    assert_eq!(t.addresses, b.addresses, "{name}: addresses");
    assert_eq!(t.relative_base, b.relative_base, "{name}: relative_base");
    assert_eq!(t.seqs_of_names, b.seqs, "{name}: seqs_of_names");
    assert_eq!(listed(k), b.syms, "{name}: symbols");
}

#[test]
fn kallsyms_synthetic() {
    for (name, spec, encoding) in variants() {
        for elf in [true, false] {
            let spec = Spec { elf, ..spec };
            let b = build(&spec, &symbols_for(&spec));
            let name = format!("{name} (elf {elf})");
            // A raw image with place-relative entries needs the base from the caller.
            let k = if elf {
                Kallsyms::find(&b.image)
            } else {
                Kallsyms::find_with_base(&b.image, spec.base)
            };
            let k = k.unwrap_or_else(|e| panic!("{name}: {e}"));
            check(&name, &b, &k);
            let ev = k.evidence();
            assert_eq!(ev.encoding, encoding, "{name}");
            assert_eq!(
                ev.pointer_bytes,
                u8::try_from(spec.pointer).unwrap(),
                "{name}"
            );
        }
    }
}

#[test]
fn kallsyms_token_index() {
    let b = v7();
    assert_eq!(found(&b).table_offsets().token_index, b.token_index);
    // Not starting at 0, or not increasing, is not an index.
    for (at, byte) in [(b.token_index, 1), (b.token_index + 2 * 200 + 1, 0)] {
        let mut image = b.image.clone();
        image[at] = byte;
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoTokenTable
        );
    }
}

#[test]
fn kallsyms_token_table() {
    let b = v7();
    let k = found(&b);
    assert_eq!(k.table_offsets().token_table, b.token_table);
    // A character that stands alone stands for itself.
    assert_eq!(k.token(b'T'), b"T");
    let mut at = b.token_table;
    for code in 0..=255u8 {
        let end = at + b.image[at..].iter().position(|&c| c == 0).unwrap();
        assert_eq!(k.token(code), &b.image[at..end], "token {code}");
        at = end + 1;
    }
    // A string cut short no longer matches the index.
    let t = (b.token_table..b.token_index)
        .find(|&i| b.image[i] != 0 && b.image[i + 1] != 0)
        .unwrap();
    let mut image = b.image.clone();
    image[t + 1] = 0;
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
    // A single-character token that is not its own code.
    let mut at = b.token_table;
    for _ in 0..b'T' {
        at += b.image[at..].iter().position(|&c| c == 0).unwrap() + 1;
    }
    let mut image = b.image.clone();
    image[at] = b'U';
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
}

#[test]
fn kallsyms_names() {
    let b = v7();
    let k = found(&b);
    // The emitter's long names need the two-byte length.
    assert!(b.records.iter().any(|&r| b.image[r] & 0x80 != 0));
    assert!(b.syms.iter().any(|s| s.name.len() > 300));
    assert_eq!(listed(&k), b.syms);
    assert_eq!(
        k.symbol(k.len() - 1).unwrap().name.to_string(),
        "some_data_19"
    );
    assert!(k.symbol(k.len()).is_none());
    // A length that runs on, or a type that is no letter, breaks the walk.
    for (at, byte) in [(b.records[300], 0x7f), (b.records[300] + 1, b'7')] {
        let mut image = b.image.clone();
        image[at] = byte;
        assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    }
}

#[test]
fn kallsyms_markers() {
    let b = v7();
    assert_eq!(found(&b).table_offsets().markers, b.markers);
    assert!(b.syms.len() > 512, "three markers");
    for k in 0..3 {
        let mut image = b.image.clone();
        image[b.markers + 4 * k] ^= 1;
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoNames,
            "marker {k}"
        );
    }
}

#[test]
fn kallsyms_num_syms() {
    let spec = Spec::v7();
    // One marker, the edges of a block and several blocks.
    for n in [21 + 2, 255, 256, 257, 512, 513] {
        let syms = symbols(n - 20, 0xffff_ffff_8100_0000, false);
        assert_eq!(syms.len(), n);
        let b = build(&spec, &syms);
        let k = found(&b);
        assert_eq!(k.len(), u32::try_from(n).unwrap());
        assert_eq!(listed(&k), syms);
    }
    let b = v7();
    for wrong in [-1i32, 1, 256] {
        let mut image = b.image.clone();
        let v = i32::try_from(b.syms.len()).unwrap() + wrong;
        image[b.num_syms..b.num_syms + 4].copy_from_slice(&v.to_le_bytes());
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoNames,
            "off by {wrong}"
        );
    }
}

#[test]
fn kallsyms_layout_order() {
    for (name, spec, _) in variants() {
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        let want = match spec.order {
            Order::AddressesFirst => Layout::AddressesFirst,
            Order::CountFirst => Layout::CountFirst,
        };
        assert_eq!(k.evidence().layout, want, "{name}");
    }
}

/// The offsets rule of each version range rejects a table that breaks it.
#[test]
fn kallsyms_offsets() {
    for (name, spec, encoding) in variants() {
        let syms = symbols_for(&spec);
        let b = build(&spec, &syms);
        assert_eq!(found(&b).evidence().encoding, encoding, "{name}");
        if spec.encoding == Encoding::Absolute {
            continue;
        }
        // One entry out of address order.
        let mut image = b.image.clone();
        let at = b.addresses + 4 * 400;
        let low = if spec.big_endian { at } else { at + 3 };
        image[low] ^= 0x40;
        let symbols = u32::try_from(syms.len()).unwrap();
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoAddresses { symbols },
            "{name}"
        );
    }
}

#[test]
fn kallsyms_addresses() {
    let mut seen = 0;
    for (name, spec, encoding) in variants() {
        if encoding != AddressEncoding::Absolute {
            continue;
        }
        seen += 1;
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        assert_eq!(k.evidence().encoding, AddressEncoding::Absolute, "{name}");
        assert_eq!(k.evidence().relative_base, None, "{name}");
        assert_eq!(listed(&k), b.syms, "{name}");
        // A pointer that goes backwards.
        let mut image = b.image.clone();
        let at = b.addresses + spec.pointer * 400;
        image[at..at + spec.pointer].fill(0);
        assert!(Kallsyms::find(&image).is_err(), "{name}");
    }
    assert!(seen >= 4);
}

#[test]
fn kallsyms_relative_base() {
    let b = build(&variants()[3].1, &symbols_for(&variants()[3].1));
    let k = found(&b);
    assert_eq!(k.evidence().relative_base, Some(b.syms[0].addr));
    assert_eq!(k.symbol(0).unwrap().address, b.syms[0].addr);
    assert!(k.table_offsets().relative_base.is_some());
    // Moving the base moves every address with it.
    let mut image = b.image.clone();
    let at = b.relative_base.unwrap();
    image[at + 2] ^= 0x01;
    let moved = Kallsyms::find(&image).unwrap();
    assert_eq!(moved.symbol(5).unwrap().address, b.syms[5].addr ^ 0x1_0000);
    // A base that is no address.
    image[at..at + 8].fill(0);
    assert!(Kallsyms::find(&image).is_err());
    // v7.0 has none.
    assert_eq!(found(&v7()).evidence().relative_base, None);
}

#[test]
fn kallsyms_seqs_of_names() {
    let b = v7();
    let k = found(&b);
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    assert_eq!(k.table_offsets().seqs_of_names, b.seqs);
    // Lookup goes through the index: the first of equal names, as the generator orders them.
    for s in b.syms.iter().step_by(13) {
        let got = k.lookup(s.name.as_bytes()).unwrap();
        let first = b.syms.iter().find(|x| x.name == s.name).unwrap();
        assert_eq!(
            (got.address, got.name.to_string()),
            (first.addr, s.name.clone())
        );
    }
    assert!(k.lookup(b"no_such_symbol").is_none());
    assert!(k.lookup(b"").is_none());
    assert!(k.lookup(b"zzzz").is_none());

    // Two entries exchanged, a repeated index and one out of range are mismatches, not errors.
    let at = b.seqs.unwrap();
    let mut swapped = b.image.clone();
    for i in 0..3 {
        swapped.swap(at + 300 + i, at + 303 + i);
    }
    let mut repeated = b.image.clone();
    repeated.copy_within(at + 300..at + 303, at + 303);
    let mut wild = b.image.clone();
    wild[at + 300] = 0xff;
    for image in [swapped, repeated, wild] {
        let k = Kallsyms::find(&image).unwrap();
        assert_eq!(k.evidence().seqs, SeqsCheck::Mismatch);
        assert_eq!(k.lookup(b"_stext").unwrap().address, b.syms[1].addr);
    }
    // Before v6.2 there is none.
    let spec = variants()[9].1;
    let old = build(&spec, &symbols_for(&spec));
    assert_eq!(found(&old).evidence().seqs, SeqsCheck::Absent);
    assert_eq!(
        found(&old).lookup(b"_stext").unwrap().address,
        old.syms[1].addr
    );
}

#[test]
fn kallsyms_decode() {
    for (name, spec, _) in variants() {
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        assert_eq!(k.len() as usize, b.syms.len(), "{name}");
        assert!(!k.is_empty());
        // Random access agrees with the walk, across the marker blocks.
        for i in [0, 1, 255, 256, 257, 511, 512, b.syms.len() - 1] {
            let s = k.symbol(u32::try_from(i).unwrap()).unwrap();
            assert_eq!(s.index as usize, i);
            assert_eq!(s.address, b.syms[i].addr, "{name} {i}");
            assert_eq!(s.kind, char::from(b.syms[i].kind), "{name} {i}");
            assert!(s.name.is(b.syms[i].name.as_bytes()), "{name} {i}");
            assert!(!s.name.is(b"x"));
        }
    }
}

#[test]
fn kallsyms_endian_width() {
    for (name, spec, _) in variants() {
        for elf in [true, false] {
            let spec = Spec { elf, ..spec };
            let b = build(&spec, &symbols_for(&spec));
            let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
            let ev = k.evidence();
            let endian = if spec.big_endian {
                Endian::Big
            } else {
                Endian::Little
            };
            assert_eq!(ev.endian, endian, "{name}");
            assert_eq!(usize::from(ev.pointer_bytes), spec.pointer, "{name}");
            assert_eq!(usize::from(ev.count_bytes), spec.count, "{name}");
            assert!(ev.hypotheses >= 1);
        }
    }
}

#[test]
fn kallsyms_base_address() {
    let text = 0xffff_ffff_8100_0000;
    // An ELF image places the entries through its load segment, whatever the caller says.
    let b = v7();
    let k = Kallsyms::find_with_base(&b.image, 0x1234_0000).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::ElfSegments);
    assert_eq!(k.text_address(), Some(text));
    // A raw image: the caller's base, else offsets from the start of the image.
    let spec = Spec {
        elf: false,
        ..Spec::v7()
    };
    let b = build(&spec, &symbols_for(&spec));
    let k = Kallsyms::find_with_base(&b.image, text).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::CallerBase);
    assert_eq!(k.text_address(), Some(text));
    let k = found(&b);
    assert_eq!(k.evidence().mapping, Mapping::ImageRelative);
    assert_eq!(k.text_address(), Some(0));
    assert_eq!(k.symbol(5).unwrap().address, b.syms[5].addr - text);
    // A relative base stores the address itself.
    let spec = Spec {
        elf: false,
        ..variants()[3].1
    };
    let b = build(&spec, &symbols_for(&spec));
    let k = found(&b);
    assert_eq!(k.evidence().mapping, Mapping::Stored);
    assert_eq!(k.text_address(), Some(text));
}

/// An odd symbol count leaves 4 bytes of padding between a 64-bit image's offsets and its `relative_base`.
#[test]
fn kallsyms_relative_base_after_padding() {
    let text = 0xffff_ffff_8100_0000;
    for (encoding, elf) in [E::BaseRelative, E::BaseRelativePercpu]
        .into_iter()
        .flat_map(|e| [(e, true), (e, false)])
    {
        let percpu = encoding == E::BaseRelativePercpu;
        let spec = Spec {
            align: 8,
            encoding: if percpu {
                Encoding::Percpu
            } else {
                Encoding::BaseRelative
            },
            elf,
            ..Spec::v7()
        };
        for count in [700, 701] {
            let b = build(&spec, &symbols(count, text, percpu));
            let k = found(&b);
            assert_eq!(k.evidence().relative_base, Some(text), "{}", b.syms.len());
            check("after padding", &b, &k);
        }
    }
}

/// Deterministic noise.
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24).to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn kallsyms_negative() {
    for image in [
        Vec::new(),
        vec![0; 100_000],
        vec![0xff; 100_000],
        noise(1 << 20, 7),
        b"Linux version 6.1.0 (a@b) #1\n".repeat(1000),
    ] {
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoTokenTable
        );
    }
    let b = v7();
    // Cut anywhere before the end of the last table: a typed error, never a table.
    let end = b.seqs.unwrap();
    for cut in [
        b.num_syms + 2,
        b.names + 100,
        b.markers,
        b.token_table,
        b.token_index + 100,
        b.addresses + 4,
        end - 1,
    ] {
        assert!(Kallsyms::find(&b.image[..cut]).is_err(), "cut at {cut}");
    }
    // Cut in the name index: the table is recovered and says the check failed.
    let k = Kallsyms::find(&b.image[..end + 30]);
    if let Ok(k) = k {
        assert_eq!(k.evidence().seqs, SeqsCheck::Mismatch);
        assert_eq!(listed(&k).len(), b.syms.len());
    }
    let mut image = b.image.clone();
    image[b.markers + 4] ^= 4;
    assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    // The address table gone: the names alone are no answer.
    let mut image = b.image.clone();
    image[b.addresses..b.seqs.unwrap()].fill(0);
    let symbols = u32::try_from(b.syms.len()).unwrap();
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoAddresses { symbols }
    );
    assert!(
        KallsymsError::NoAddresses { symbols: 3 }
            .to_string()
            .starts_with('3')
    );
}

#[test]
fn kallsyms_hostile() {
    let b = v7();
    // A count past the cap, or past what the image could hold.
    for n in [u32::MAX, 1 << 24, (1 << 24) + 1, 0] {
        let mut image = b.image.clone();
        image[b.num_syms..b.num_syms + 4].copy_from_slice(&n.to_le_bytes());
        assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    }
    // Flipped bytes anywhere in the tables, and images cut at any point, never panic.
    for (name, spec, _) in variants() {
        let spec = Spec { elf: false, ..spec };
        let b = build(&spec, &symbols(300, 0xc100_0000, false));
        let r = noise(8 * 60, 99);
        for c in r.chunks_exact(8) {
            let at = u32::from_le_bytes(c[..4].try_into().unwrap()) as usize % b.image.len();
            let mut image = b.image.clone();
            image[at] ^= c[4] | 1;
            if let Ok(k) = Kallsyms::find(&image) {
                assert!(k.symbols().count() <= image.len(), "{name}");
                let _ = k.text_address();
                let _ = k.lookup(b"init_page_1");
            }
            let _ = Kallsyms::find(&b.image[..at]);
        }
    }
    // Index-shaped noise is bounded: many candidates, each of them rejected, then the search stops.
    let index: Vec<u8> = (0..256u16).flat_map(|i| (2 * i).to_le_bytes()).collect();
    let image = index.repeat(10_000);
    assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::Limit);
    // `identify` is unchanged by any of it.
    let _ = identify(&image);
}

fn real() -> Option<Vec<u8>> {
    let path = std::env::var_os("VMLINUXKIT_REAL_VMLINUX")?;
    Some(std::fs::read(path).expect("read VMLINUXKIT_REAL_VMLINUX"))
}

/// A real `vmlinux` without a `System.map`: the table is checked against itself. It names its own tables
/// (`KALLSYMS_ALL`) and the banner, so their recovered addresses must be where the search found them.
#[test]
#[ignore = "needs a real vmlinux: set VMLINUXKIT_REAL_VMLINUX"]
fn kallsyms_real_self_check() {
    let image = real().expect("VMLINUXKIT_REAL_VMLINUX");
    let k = Kallsyms::find(&image).expect("a table");
    let ev = k.evidence();
    let t = k.table_offsets();
    println!("{} symbols, {ev:?}", k.len());
    assert_ne!(ev.seqs, SeqsCheck::Mismatch);
    let elf = vmlinuxkit::Vmlinux::parse(&image).expect("an ELF vmlinux");
    let offset_of = |addr: u64| {
        elf.load_segments()
            .find(|s| addr >= s.vaddr && addr - s.vaddr < s.filesz)
            .map(|s| usize::try_from(addr - s.vaddr + s.offset).unwrap())
    };
    let mut own = 0;
    for (name, at) in [
        ("kallsyms_num_syms", Some(t.num_syms)),
        ("kallsyms_names", Some(t.names)),
        ("kallsyms_markers", Some(t.markers)),
        ("kallsyms_token_table", Some(t.token_table)),
        ("kallsyms_token_index", Some(t.token_index)),
        ("kallsyms_offsets", Some(t.addresses)),
        ("kallsyms_relative_base", t.relative_base),
        ("kallsyms_seqs_of_names", t.seqs_of_names),
    ] {
        if let Some(s) = k.lookup(name.as_bytes()) {
            assert_eq!(offset_of(s.address), at, "{name} at {:#x}", s.address);
            own += 1;
        }
    }
    let banner = k.lookup(b"linux_banner").expect("linux_banner");
    let at = offset_of(banner.address).expect("in a segment");
    assert!(image[at..].starts_with(b"Linux version "));
    println!("{own} of the tables' own symbols agree; linux_banner agrees");
    assert_eq!(k.text_address(), elf.link_base().map(|l| l.vaddr));
}

/// The recovered (type, name, address) set must equal `System.map`, less what the generator drops: types
/// `u`, `n` and absolute symbols other than the four it keeps (`is_ignored_symbol`).
#[test]
#[ignore = "needs VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
fn kallsyms_system_map() {
    let image = real().expect("VMLINUXKIT_REAL_VMLINUX");
    let map = std::env::var("VMLINUXKIT_REAL_SYSTEM_MAP").expect("VMLINUXKIT_REAL_SYSTEM_MAP");
    let map = std::fs::read_to_string(map).expect("read System.map");
    let kept = [
        "__kernel_syscall_via_break",
        "__kernel_syscall_via_epc",
        "__kernel_sigtramp",
        "__gp",
    ];
    let mut excluded = 0;
    let mut want: Vec<Sym> = map
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let addr = u64::from_str_radix(f.next()?, 16).ok()?;
            let kind = f.next()?.bytes().next()?;
            let name = f.next()?.to_string();
            if matches!(kind, b'u' | b'n')
                || (kind.eq_ignore_ascii_case(&b'A') && !kept.contains(&name.as_str()))
            {
                excluded += 1;
                return None;
            }
            Some(Sym { addr, kind, name })
        })
        .collect();
    let k = Kallsyms::find(&image).expect("a table");
    let mut got = listed(&k);
    println!(
        "kallsyms {} symbols, System.map {} kept and {excluded} excluded, {:?}",
        got.len(),
        want.len(),
        k.evidence()
    );
    got.sort();
    want.sort();
    let missing: Vec<_> = want
        .iter()
        .filter(|s| got.binary_search(s).is_err())
        .take(5)
        .collect();
    let extra: Vec<_> = got
        .iter()
        .filter(|s| want.binary_search(s).is_err())
        .take(5)
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing {missing:?}, extra {extra:?}"
    );
    assert_eq!(got.len(), want.len());
    assert_eq!(got, want);
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    let text = want.iter().find(|s| s.name == "_text").map(|s| s.addr);
    assert_eq!(k.text_address(), text);

    // The same kernel as a raw image (its first load segment, no ELF header), placed by the caller's base.
    let elf = vmlinuxkit::Vmlinux::parse(&image).expect("an ELF vmlinux");
    let load = elf.load_segments().next().expect("a segment");
    let from = usize::try_from(load.offset).unwrap();
    let raw = &image[from..from + usize::try_from(load.filesz).unwrap()];
    let k = Kallsyms::find_with_base(raw, load.vaddr).expect("a table in the raw image");
    assert_eq!(k.evidence().mapping, Mapping::CallerBase);
    let mut got = listed(&k);
    got.sort();
    assert_eq!(got, want);
}

/// A real file in which there is nothing to find: a kernel built without `CONFIG_KALLSYMS`, or one still
/// compressed.
#[test]
#[ignore = "needs VMLINUXKIT_REAL_NO_KALLSYMS"]
fn kallsyms_real_negative() {
    let path =
        std::env::var_os("VMLINUXKIT_REAL_NO_KALLSYMS").expect("VMLINUXKIT_REAL_NO_KALLSYMS");
    let image = std::fs::read(path).expect("read VMLINUXKIT_REAL_NO_KALLSYMS");
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
}
