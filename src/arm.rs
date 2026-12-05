use crate::Error;
use crate::bytes::{Endian, slice, u32_e, u32_le};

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
}
