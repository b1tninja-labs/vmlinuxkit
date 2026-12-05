use crate::Error;
use crate::bytes::{Endian, slice, u32_e, u32_le};
use crate::fdt::FdtHeader;

/// The words a 32-bit ARM `zImage` carries after its first branch (`arch/arm/boot/compressed/head.S`,
/// with the values from `vmlinux.lds.S`, tag v6.12). The `MZ` EFI variant and the extension table's
/// contents are not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmZImage {
    /// Byte order of the image, from which way round the magic word is stored.
    pub endian: Endian,
    /// The word at 0x28: where the image expects to be loaded and run (absolute).
    pub start: u32,
    /// The word at 0x2C: the address of its end.
    pub end: u32,
    /// The word at 0x30 equals `0x04030201` in the image's own byte order.
    pub endian_flag_ok: bool,
    /// The word at 0x34 is `0x45454545`.
    pub marker_ok: bool,
    /// The word at 0x38: the offset of the extension table from the start of the image.
    pub table_offset: u32,
}

impl ArmZImage {
    /// The magic word at offset 0x24 of a little-endian image.
    pub const MAGIC: u32 = 0x016f_2818;

    /// Reads the header words. A big-endian (BE8) build stores every word byte-swapped, so the magic
    /// reads as [`Self::MAGIC`] swapped.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 0x3C bytes are given, [`Error::BadMagic`] when the word at
    /// 0x24 is the magic in neither byte order.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, 0x3c)?;
        let raw = u32_le(d, 0x24)?;
        let endian = if raw == Self::MAGIC {
            Endian::Little
        } else if raw.swap_bytes() == Self::MAGIC {
            Endian::Big
        } else {
            return Err(Error::BadMagic);
        };
        let word = |off| u32_e(d, off, endian);
        Ok(Self {
            endian,
            start: word(0x28)?,
            end: word(0x2c)?,
            endian_flag_ok: word(0x30)? == 0x0403_0201,
            marker_ok: word(0x34)? == 0x4545_4545,
            table_offset: word(0x38)?,
        })
    }

    /// `end - start`, when `end` is not below `start`.
    #[must_use]
    pub const fn size(&self) -> Option<u32> {
        self.end.checked_sub(self.start)
    }

    /// Looks for a devicetree appended after the zImage proper. `head.S` (v6.12) compares the word at
    /// `_edata` with the devicetree magic; `_edata` is the header's end word (offset 0x2C), so a
    /// zImage linked at `start` ends `end - start` bytes into the file. Only the first tree is reported.
    ///
    /// Returns `Ok(None)` when the header's size is unusable, the file ends there, or the bytes there are
    /// not a devicetree.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when a devicetree starts there but its `totalsize` is under the 40-byte
    /// header or runs past `d`.
    pub fn appended_dtb(&self, d: &[u8]) -> Result<Option<AppendedDtb>, Error> {
        let Some(size) = self.size() else {
            return Ok(None);
        };
        let Ok(offset) = usize::try_from(size) else {
            return Ok(None);
        };
        let Some(rest) = d.get(offset..) else {
            return Ok(None);
        };
        if !rest.starts_with(&FdtHeader::MAGIC.to_be_bytes()) {
            return Ok(None);
        }
        let total = u32_e(rest, 4, Endian::Big)?;
        let length = usize::try_from(total).map_err(|_| Error::OutOfRange)?;
        if length < 40 || length > rest.len() {
            return Err(Error::OutOfRange);
        }
        Ok(Some(AppendedDtb { offset, length }))
    }
}

/// A devicetree appended to a zImage (`CONFIG_ARM_APPENDED_DTB`): where it starts and how long its
/// header says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendedDtb {
    /// File offset of the devicetree, which is the zImage's own end (`_edata`).
    pub offset: usize,
    /// `totalsize` from the devicetree header.
    pub length: usize,
}

/// The size of the decompressed kernel, from the stream the zImage carries: the little-endian `u32` in
/// the last four bytes of the compressed data. `head.S` (v6.12) reads it from `input_data_end - 4` a
/// byte at a time (`get_unaligned_le32`, whatever the build's endianness), before it decides where to
/// relocate. Pass the stream itself (`input_data` to `input_data_end`), not the whole zImage: the
/// stream sits before the `.got` and `.data` that end the image, so its end is not the end of the file,
/// and finding it without decoding is not possible.
///
/// # Errors
///
/// [`Error::Truncated`] when `stream` is under four bytes.
pub fn arm_inflated_size(stream: &[u8]) -> Result<u32, Error> {
    let at = stream.len().checked_sub(4).ok_or(Error::Truncated)?;
    u32_le(stream, at)
}
