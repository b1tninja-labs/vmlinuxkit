//! Tests for the `meta` rows of `ROADMAP.md`; stubs for unbuilt rows are filled in when the row is built, never deleted.
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

use vmlinuxkit::{Banner, Error, MAX_BANNER, Preempt, find_banner, find_banners};

/// Writes a banner from the description in `init/version-timestamp.c`: the pieces joined by the literal text
/// the kernel's string concatenation uses. Independent of the parser.
fn emit(release: &str, by: &str, host: &str, cc: &str, ld: &str, uts: &str) -> Vec<u8> {
    format!("Linux version {release} ({by}@{host}) ({cc}, {ld}) {uts}\n").into_bytes()
}

fn parse(d: &[u8]) -> Banner<'_> {
    Banner::parse(d).expect("banner")
}

#[test]
fn meta_banner_parse() {
    // The shape from facts-kallsyms section 3, with the build number, SMP, a preempt flag and a timestamp.
    let b = emit(
        "6.12.0-test",
        "builder",
        "build-host",
        "gcc (Debian 12.2.0-14) 12.2.0",
        "GNU ld (GNU Binutils for Debian) 2.40",
        "#7 SMP PREEMPT_DYNAMIC Thu Nov 21 10:00:00 UTC 2024",
    );
    let p = parse(&b);
    assert_eq!(p.release, b"6.12.0-test");
    assert_eq!(p.user, Some(&b"builder"[..]));
    assert_eq!(p.host, Some(&b"build-host"[..]));
    assert_eq!(p.compiler, Some(&b"gcc (Debian 12.2.0-14) 12.2.0"[..]));
    assert_eq!(
        p.linker,
        Some(&b"GNU ld (GNU Binutils for Debian) 2.40"[..])
    );
    assert_eq!(
        p.compiler_string,
        Some(&b"gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40"[..])
    );
    assert_eq!(
        p.uts_version,
        Some(&b"#7 SMP PREEMPT_DYNAMIC Thu Nov 21 10:00:00 UTC 2024"[..])
    );
    assert_eq!(p.build_number, Some(7));
    assert!(p.smp);
    assert_eq!(p.preempt, Preempt::Dynamic);
    assert_eq!(p.timestamp, b"Thu Nov 21 10:00:00 UTC 2024");
    assert!(p.unparsed.is_empty() && p.is_complete() && p.is_fully_parsed());

    // Each flag of init/Makefile, alone and combined; a uniprocessor kernel has no SMP.
    for (uts, smp, pre) in [
        (
            "#1 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024",
            true,
            Preempt::Preempt,
        ),
        (
            "#1 SMP PREEMPT_RT Mon Jan  1 00:00:00 UTC 2024",
            true,
            Preempt::Rt,
        ),
        (
            "#1 PREEMPT Mon Jan  1 00:00:00 UTC 2024",
            false,
            Preempt::Preempt,
        ),
        ("#1 SMP Mon Jan  1 00:00:00 UTC 2024", true, Preempt::None),
        ("#1 Mon Jan  1 00:00:00 UTC 2024", false, Preempt::None),
    ] {
        let b = emit("5.10.1", "u", "h", "cc 1", "ld 2", uts);
        let p = parse(&b);
        assert_eq!((p.smp, p.preempt), (smp, pre), "{uts}");
        assert_eq!(p.build_number, Some(1));
        assert_eq!(p.timestamp, b"Mon Jan  1 00:00:00 UTC 2024", "{uts}");
    }

    // The placeholder a real kernel links first: no number and no timestamp.
    let b = emit(
        "6.6.87.2-x",
        "root",
        "h",
        "gcc (GCC) 11.2.0",
        "GNU ld 2.37",
        "# SMP PREEMPT_DYNAMIC ",
    );
    let p = parse(&b);
    assert_eq!(p.build_number, None);
    assert!(p.smp && p.preempt == Preempt::Dynamic);
    assert!(p.timestamp.is_empty());
    assert!(!p.is_complete() && p.is_fully_parsed());

    // A compiler string with no ", " keeps the whole string as the compiler; an '@' in the user stays in it.
    let b = b"Linux version 4.19.0 (a@b@host) (clang version 14) #3 SMP x\n".to_vec();
    let p = parse(&b);
    assert_eq!((p.user, p.host), (Some(&b"a@b"[..]), Some(&b"host"[..])));
    assert_eq!(
        (p.compiler, p.linker),
        (Some(&b"clang version 14"[..]), None)
    );

    // A number too large for u32 is not guessed at; a missing newline is accepted by parse.
    let b = b"Linux version 3.0 (u@h) (c, l) #99999999999 SMP t".to_vec();
    let p = parse(&b);
    assert_eq!(p.build_number, None);
    assert!(p.smp);

    // Parts that do not match stay raw, with what was read before them kept.
    let b = b"Linux version 6.1.0 (nobody here) (c) #1\n".to_vec();
    let p = parse(&b);
    assert_eq!(p.release, b"6.1.0");
    assert_eq!(p.user, None);
    assert_eq!(p.unparsed, b" (nobody here) (c) #1");
    assert!(!p.is_fully_parsed());
    let b2 = b"Linux version 6.1.0 (u@h) no compiler\n".to_vec();
    let p = parse(&b2);
    assert_eq!(p.user, None);
    assert_eq!(p.unparsed, b" (u@h) no compiler");
    assert_eq!(p.uts_version, None);
    // A compiler part that never reaches a `#`: user and host are kept, the rest stays raw.
    let b4 = b"Linux version 6.1.0 (u@h) (gcc 12, ld 2) no hash\n".to_vec();
    let p = parse(&b4);
    assert_eq!((p.user, p.host), (Some(&b"u"[..]), Some(&b"h"[..])));
    assert_eq!(p.unparsed, b"gcc 12, ld 2) no hash");
    assert_eq!(p.compiler_string, None);
    let b3 = b"Linux version 6.1.0\n".to_vec();
    assert_eq!(parse(&b3).unparsed, b"");

    // Hostile and wrong input: typed errors, never a panic.
    assert_eq!(Banner::parse(b"").err(), Some(Error::BadMagic));
    assert_eq!(Banner::parse(b"Linux version").err(), Some(Error::BadMagic));
    assert_eq!(
        Banner::parse(b"linux version 1.0 (a@b)").err(),
        Some(Error::BadMagic)
    );
    assert_eq!(
        Banner::parse(b"Linux version \n").err(),
        Some(Error::Malformed)
    );
    assert_eq!(
        Banner::parse(b"Linux version x.y (a@b)\n").err(),
        Some(Error::Malformed)
    );
    let mut long = b"Linux version 6.1.0 (".to_vec();
    long.resize(MAX_BANNER * 4, b'a');
    let p = parse(&long);
    assert!(p.text.len() <= MAX_BANNER);
    for n in 0..b.len() {
        let _ = Banner::parse(&b[..n]);
    }
}

/// Deterministic noise, never a banner by chance.
fn noise(n: usize, mut x: u32) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn meta_banner_find() {
    let placeholder = emit(
        "6.6.1-t",
        "root",
        "h",
        "gcc 11",
        "ld 2",
        "# SMP PREEMPT_DYNAMIC ",
    );
    let finalb = emit(
        "6.6.1-t",
        "root",
        "h",
        "gcc 11",
        "ld 2",
        "#1 SMP PREEMPT_DYNAMIC Thu Jun  5 18:30:46 UTC 2025",
    );
    let proc_banner = b"%s version %s (root@h) (gcc 11, ld 2) %s\n\0".to_vec();
    let mut img = noise(3000, 1);
    let at_placeholder = img.len();
    img.extend_from_slice(&placeholder);
    img.push(0);
    img.extend_from_slice(&noise(500, 2));
    img.extend_from_slice(&proc_banner);
    let at_final = img.len();
    img.extend_from_slice(&finalb);
    img.push(0);
    img.extend_from_slice(&noise(700, 3));

    // Both copies are found in file order, at their offsets; the final one is preferred.
    let all: Vec<_> = find_banners(&img).collect();
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].offset, all[1].offset), (at_placeholder, at_final));
    assert!(!all[0].is_complete() && all[1].is_complete());
    let best = find_banner(&img).expect("banner");
    assert_eq!(best.offset, at_final);
    assert_eq!(best.build_number, Some(1));
    // Only the placeholder: it is returned, flagged incomplete.
    let only: Vec<u8> = [&noise(100, 4)[..], &placeholder[..]].concat();
    let b = find_banner(&only).expect("banner");
    assert_eq!(b.offset, 100);
    assert!(!b.is_complete());
    // At offset 0, with no NUL after it.
    assert_eq!(find_banner(&finalb).map(|b| b.offset), Some(0));

    // Negative controls: each returns None, none panics.
    assert!(find_banner(&[]).is_none());
    assert!(find_banner(&noise(1 << 16, 9)).is_none());
    assert!(find_banner(b"no banner here at all").is_none());
    let truncated = &finalb[..finalb.len() - 1]; // the newline is gone
    assert!(find_banner(truncated).is_none());
    assert!(find_banner(&finalb[..30]).is_none());
    let mut corrupted = finalb.clone();
    corrupted[7] = b'X'; // "Linux vXrsion"
    assert!(find_banner(&corrupted).is_none());
    let mut no_dot = finalb.clone();
    no_dot[14..21].copy_from_slice(b"6061tXY"); // a release with no dot
    assert!(find_banner(&no_dot).is_none());
    let mut ctrl = finalb.clone();
    ctrl[40] = 0x01; // a control byte inside the line
    assert!(find_banner(&ctrl).is_none());
    let mut shape = finalb.clone();
    shape[21] = b'['; // " (" no longer follows the release
    assert!(find_banner(&shape).is_none());
    let mut long = b"Linux version 6.1.0 (u@h) (c, l) #1 ".to_vec();
    long.resize(MAX_BANNER + 10, b'a');
    long.push(b'\n'); // a newline past the cap
    assert!(find_banner(&long).is_none());
    // The search is bounded by the image: many overlapping prefixes with no newline stay linear-ish.
    let many = b"Linux version 1.2 ".repeat(100_000);
    assert!(find_banner(&many).is_none());
}

fn real(var: &str) -> Vec<u8> {
    std::fs::read(std::env::var(var).unwrap_or_else(|_| panic!("{var}"))).unwrap()
}

#[test]
#[ignore = "meta.banner-find real input: set VMLINUXKIT_REAL_VMLINUX (the inflated vmlinux) and VMLINUXKIT_REAL_BZIMAGE (its bzImage)"]
fn meta_banner_real() {
    let vm = real("VMLINUXKIT_REAL_VMLINUX");
    let bz = real("VMLINUXKIT_REAL_BZIMAGE");
    let report = vmlinuxkit::identify(&bz);
    let header = report
        .x86
        .expect("setup header")
        .version_string
        .expect("version string");
    let b = find_banner(&vm).expect("banner in vmlinux");
    assert!(
        b.is_complete(),
        "the final banner is chosen: {:?}",
        String::from_utf8_lossy(b.text)
    );
    // The setup header string is `<release> (<user>@<host>) <uts_version>`.
    let mut want = Vec::new();
    want.extend_from_slice(b.release);
    want.extend_from_slice(b" (");
    want.extend_from_slice(b.user.unwrap());
    want.push(b'@');
    want.extend_from_slice(b.host.unwrap());
    want.extend_from_slice(b") ");
    want.extend_from_slice(b.uts_version.unwrap());
    assert_eq!(want, header, "banner against the bzImage header string");
}

#[test]
#[ignore = "meta.uts-ns: not built (M6)"]
fn meta_uts_ns() {}

#[test]
#[ignore = "meta.ikconfig: not built (M6)"]
fn meta_ikconfig() {}

#[test]
#[ignore = "meta.ikheaders: not built (M6)"]
fn meta_ikheaders() {}

#[test]
#[ignore = "meta.version-agree: not built (M6)"]
fn meta_version_agree() {}
