//! `payload.sniff-scan`: a search, not a parse. When no header says where the compressed payload is,
//! look through the image for the longer stream signatures `scripts/extract-vmlinux` tries
//! (`docs/facts-kallsyms.md` section 5) and report every offset with the evidence behind it.
//!
//! A hit is a candidate, never a finding: a signature of three to six bytes occurs by chance in any
//! large file. The evidence says how much was checked (the signature length, and for gzip and
//! Zstandard whether the header after it parses); the only proof is that the caller's decompressor
//! inflates the range to a kernel (`Payload::decompress_validated`). The scan reads each byte of the
//! image once per signature and stops after [`MAX_CANDIDATES`] hits (or the cap given).

use crate::gzip::GzipHeader;
use crate::payload::Compression;
use crate::zstd::ZstdFrameHeader;

/// The most candidates reported unless a smaller cap is asked for.
pub const MAX_CANDIDATES: usize = 4096;

/// The signatures searched for, and nothing else.
const SIGNATURES: [(&[u8], Compression); 7] = [
    (&[0x1f, 0x8b, 0x08], Compression::Gzip),
    (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Compression::Xz),
    (b"BZh", Compression::Bzip2),
    (&[0x5d, 0x00, 0x00, 0x00], Compression::Lzma),
    (&[0x89, 0x4c, 0x5a], Compression::Lzo),
    (&[0x02, 0x21, 0x4c, 0x18], Compression::Lz4),
    (&[0x28, 0xb5, 0x2f, 0xfd], Compression::Zstd),
];

/// One place in the image where a stream signature matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Offset of the signature from the start of the image.
    pub offset: usize,
    /// The format the signature names.
    pub format: Compression,
    /// How many bytes of signature matched.
    pub signature_len: usize,
    /// Whether the format's own header, read at this offset, parses: `Some` for gzip (RFC 1952 header
    /// with no reserved flag) and Zstandard (RFC 8878 frame header), `None` where the crate reads no
    /// header (xz, lzma, bzip2, lzo, lz4).
    pub header_ok: Option<bool>,
}

/// An iterator over the candidates in an image, in offset order.
#[derive(Debug, Clone)]
pub struct PayloadScan<'a> {
    d: &'a [u8],
    pos: usize,
    emitted: usize,
    cap: usize,
    capped: bool,
}

impl<'a> PayloadScan<'a> {
    /// Scans `d` for at most [`MAX_CANDIDATES`] candidates.
    #[must_use]
    pub const fn new(d: &'a [u8]) -> Self {
        Self::with_cap(d, MAX_CANDIDATES)
    }

    /// Scans `d` for at most `cap` candidates (a `cap` above [`MAX_CANDIDATES`] is lowered to it).
    #[must_use]
    pub const fn with_cap(d: &'a [u8], cap: usize) -> Self {
        Self {
            d,
            pos: 0,
            emitted: 0,
            cap: if cap > MAX_CANDIDATES {
                MAX_CANDIDATES
            } else {
                cap
            },
            capped: false,
        }
    }

    /// Whether the scan stopped at its cap with more candidates still in the image. Meaningful once the
    /// iterator has returned `None`.
    #[must_use]
    pub const fn capped(&self) -> bool {
        self.capped
    }

    fn find(&mut self) -> Option<Candidate> {
        while self.pos < self.d.len() {
            let at = self.pos;
            self.pos += 1;
            let rest = &self.d[at..];
            for &(sig, format) in &SIGNATURES {
                if rest.starts_with(sig) {
                    let header_ok = match format {
                        Compression::Gzip => Some(GzipHeader::parse(rest).is_ok()),
                        Compression::Zstd => Some(ZstdFrameHeader::parse(rest).is_ok()),
                        _ => None,
                    };
                    return Some(Candidate {
                        offset: at,
                        format,
                        signature_len: sig.len(),
                        header_ok,
                    });
                }
            }
        }
        None
    }
}

impl Iterator for PayloadScan<'_> {
    type Item = Candidate;

    fn next(&mut self) -> Option<Candidate> {
        if self.emitted >= self.cap {
            if !self.capped && self.find().is_some() {
                self.capped = true;
            }
            return None;
        }
        let c = self.find()?;
        self.emitted += 1;
        Some(c)
    }
}
