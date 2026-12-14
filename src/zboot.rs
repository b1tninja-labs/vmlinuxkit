//! The header of an EFI zboot image (`ident.zboot`): a small EFI application that carries a compressed kernel
//! (`vmlinuz.efi` on arm64, RISC-V and `LoongArch`). The layout is `drivers/firmware/efi/libstub/zboot-header.S`,
//! read at the tags v6.1, v6.6, v6.12 and v6.18; the compression names and the appended size are
//! `Makefile.zboot` (v6.12).

use crate::Error;
use crate::bytes::{slice, u32_le};
use crate::payload::Compression;

/// `LINUX_PE_MAGIC` (`include/linux/pe.h`, v6.12), at offset 0x38 of an EFI-bootable Linux image.
pub(crate) const LINUX_PE_MAGIC: u32 = 0x8182_23cd;

/// The fields of a zboot header. All numbers are little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZbootHeader<'a> {
    /// File offset of the compressed kernel, offset 8.
    pub payload_offset: u32,
    /// Its length, offset 0xC. For every format but gzip it excludes the four size bytes that follow the stream.
    pub payload_size: u32,
    /// The NUL-terminated compression type at 0x18 (`gzip`, `lz4`, `lzma`, `lzo`, `xzkern`, `zstd22`).
    pub compression_name: &'a [u8],
    /// Whether `LINUX_PE_MAGIC` is at 0x38. Images built before v6.6 do not have it.
    pub linux_pe_magic: bool,
    /// The offset of the PE header, offset 0x3C.
    pub pe_offset: u32,
}

impl<'a> ZbootHeader<'a> {
    /// True when the image starts with `MZ`, two zero bytes and `zimg`.
    #[must_use]
    pub fn is_present(d: &[u8]) -> bool {
        d.starts_with(b"MZ\0\0zimg")
    }

    /// Reads and checks the header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 64 bytes are given, [`Error::BadMagic`] when the signature differs,
    /// [`Error::Malformed`] when the compression type is not terminated before offset 0x38.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if !Self::is_present(d) {
            return Err(Error::BadMagic);
        }
        slice(d, 0, 64)?;
        let field = slice(d, 0x18, 0x20)?;
        let end = field.iter().position(|&b| b == 0).ok_or(Error::Malformed)?;
        Ok(Self {
            payload_offset: u32_le(d, 8)?,
            payload_size: u32_le(d, 0x0c)?,
            compression_name: &field[..end],
            linux_pe_magic: u32_le(d, 0x38)? == LINUX_PE_MAGIC,
            pe_offset: u32_le(d, 0x3c)?,
        })
    }

    /// The compression the type names, or `None` for a name this crate does not know.
    #[must_use]
    pub fn compression(&self) -> Option<Compression> {
        match self.compression_name {
            b"gzip" => Some(Compression::Gzip),
            b"lz4" => Some(Compression::Lz4),
            b"lzma" => Some(Compression::Lzma),
            b"lzo" => Some(Compression::Lzo),
            b"xzkern" => Some(Compression::Xz),
            b"zstd22" => Some(Compression::Zstd),
            _ => None,
        }
    }

    /// The compressed bytes.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when the range is empty, starts inside the 64-byte header or leaves `d`.
    pub fn payload<'d>(&self, d: &'d [u8]) -> Result<&'d [u8], Error> {
        let at = usize::try_from(self.payload_offset).map_err(|_| Error::OutOfRange)?;
        let len = usize::try_from(self.payload_size).map_err(|_| Error::OutOfRange)?;
        if at < 64 || len == 0 {
            return Err(Error::OutOfRange);
        }
        slice(d, at, len).map_err(|_| Error::OutOfRange)
    }

    /// The size the decompressed kernel says it needs: the little-endian `u32` that ends a gzip stream, or the one
    /// appended after any other stream. It is the image's claim, not a checked fact.
    ///
    /// # Errors
    ///
    /// Those of [`Self::payload`]; [`Error::Unsupported`] for an unknown compression type;
    /// [`Error::OutOfRange`] when the four bytes are not inside `d`.
    pub fn uncompressed_size(&self, d: &[u8]) -> Result<u32, Error> {
        let stream = self.payload(d)?;
        let start = usize::try_from(self.payload_offset).map_err(|_| Error::OutOfRange)?;
        let at = match self.compression().ok_or(Error::Unsupported)? {
            Compression::Gzip => stream
                .len()
                .checked_sub(4)
                .and_then(|n| start.checked_add(n)),
            _ => start.checked_add(stream.len()),
        }
        .ok_or(Error::OutOfRange)?;
        u32_le(d, at).map_err(|_| Error::OutOfRange)
    }
}
