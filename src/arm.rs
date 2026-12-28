use crate::Error;
use crate::bytes::{Endian, slice, u32_e, u32_le};
use crate::fdt::FdtHeader;
use crate::pe_image::PeImage;

/// Which kernel releases lay a zImage header out this way, from the words `head.S` emits (compared at the tags
/// v3.16, v3.17, v4.14 and v4.15): the endianness flag word was added in v3.17 and the `0x45454545` marker with
/// the table offset in v4.15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArmEra {
    /// No endianness flag: a kernel older than v3.17.
    Before3_17,
    /// The flag but no marker: v3.17 to v4.14.
    From3_17,
    /// The flag and the marker: v4.15 or later.
    From4_15,
}

/// The words a 32-bit ARM `zImage` carries after its first branch (`arch/arm/boot/compressed/head.S`,
/// with the values from `vmlinux.lds.S`, tag v6.12). [`Self::extension_table`] reads the table it points at.
///
/// Three layouts exist. A little-endian build stores every word little-endian. A BE32 build stores every word
/// big-endian. A BE8 build has little-endian instructions and big-endian data: `vmlinux.lds.S` byte-swaps
/// the magic, start, end and table words with `ZIMAGE_MAGIC` so that they still read little-endian, while the two
/// literal words of `head.S` (the endianness flag and the marker) are stored big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArmZImage {
    /// Byte order the kernel was built for.
    pub endian: Endian,
    /// A BE8 build: big-endian data with a little-endian magic word.
    pub be8: bool,
    /// The word at 0x20: the branch over the header words, as stored.
    pub branch: u32,
    /// The word at 0x28: where the image expects to be loaded and run (absolute).
    pub start: u32,
    /// The word at 0x2C: the address of its end.
    pub end: u32,
    /// The word at 0x30 equals `0x04030201` in the image's data byte order.
    pub endian_flag_ok: bool,
    /// The word at 0x34 is `0x45454545`.
    pub marker_ok: bool,
    /// The word at 0x38: the offset of the extension table from the start of the image. It is one only when
    /// [`Self::marker_ok`]; on an older image these four bytes are code.
    pub table_offset: u32,
}

impl ArmZImage {
    /// The magic word at offset 0x24.
    pub const MAGIC: u32 = 0x016f_2818;

    /// The tag of the kernel-size entry of the extension table.
    pub const TAG_KERNEL_SIZE: u32 = 0x5a53_4c4b;

    /// The most entries [`Self::extension_table`] steps over. The kernel writes one.
    pub const MAX_TABLE_ENTRIES: usize = 32;

    /// The endianness flag at offset 0x30.
    const ENDIAN_FLAG: u32 = 0x0403_0201;

    /// True when the word at 0x24 is the magic in either byte order.
    #[must_use]
    pub fn is_present(d: &[u8]) -> bool {
        u32_le(d, 0x24).is_ok_and(|w| w == Self::MAGIC || w.swap_bytes() == Self::MAGIC)
    }

    /// Reads the header words.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 0x3C bytes are given, [`Error::BadMagic`] when the word at
    /// 0x24 is the magic in neither byte order.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, 0x3c)?;
        let raw = u32_le(d, 0x24)?;
        // The order the magic reads in is the order of the header words other than the two literals.
        let order = if raw == Self::MAGIC {
            Endian::Little
        } else if raw.swap_bytes() == Self::MAGIC {
            Endian::Big
        } else {
            return Err(Error::BadMagic);
        };
        let be8 = order == Endian::Little && u32_e(d, 0x30, Endian::Big)? == Self::ENDIAN_FLAG;
        let endian = if be8 { Endian::Big } else { order };
        let word = |off| u32_e(d, off, order);
        Ok(Self {
            endian,
            be8,
            branch: word(0x20)?,
            start: word(0x28)?,
            end: word(0x2c)?,
            endian_flag_ok: u32_e(d, 0x30, endian)? == Self::ENDIAN_FLAG,
            marker_ok: u32_e(d, 0x34, endian)? == 0x4545_4545,
            table_offset: word(0x38)?,
        })
    }

    /// Reads the kernel-size entry of the extension table at [`Self::table_offset`], in `d`, the same bytes the
    /// header was parsed from.
    ///
    /// The table (`vmlinux.lds.S`) is a list of entries, each a size in words (the two header words included)
    /// and a tag, ended by a size of 0. The words are in the byte order of the magic, so a BE8 image stores
    /// them little-endian. Entries with another tag are stepped over.
    ///
    /// Returns `Ok(None)` when the image has no marker (older than v4.15, so there is no table) or the table has
    /// no kernel-size entry.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the table runs past the end of `d`; [`Error::OutOfRange`] when an entry's size
    /// is too small for what it must hold or there are more than [`Self::MAX_TABLE_ENTRIES`] entries.
    pub fn extension_table(&self, d: &[u8]) -> Result<Option<ArmKernelSize>, Error> {
        if !self.marker_ok {
            return Ok(None);
        }
        let order = if self.be8 {
            Endian::Little
        } else {
            self.endian
        };
        let mut at = usize::try_from(self.table_offset).map_err(|_| Error::Truncated)?;
        for _ in 0..=Self::MAX_TABLE_ENTRIES {
            let words = u32_e(d, at, order)?;
            if words == 0 {
                return Ok(None);
            }
            let tag = u32_e(d, at.checked_add(4).ok_or(Error::Truncated)?, order)?;
            if tag == Self::TAG_KERNEL_SIZE {
                return ArmKernelSize::parse(d, at, words, order).map(Some);
            }
            if words < 2 {
                return Err(Error::OutOfRange);
            }
            at = usize::try_from(words)
                .ok()
                .and_then(|w| w.checked_mul(4))
                .and_then(|bytes| at.checked_add(bytes))
                .ok_or(Error::Truncated)?;
        }
        Err(Error::OutOfRange)
    }

    /// The releases whose header has the words this one has.
    #[must_use]
    pub const fn era(&self) -> ArmEra {
        if !self.endian_flag_ok {
            ArmEra::Before3_17
        } else if self.marker_ok {
            ArmEra::From4_15
        } else {
            ArmEra::From3_17
        }
    }

    /// The PE/COFF headers of a zImage built with the EFI stub (`efi-header.S`, v6.12): the first two bytes are
    /// `MZ` (the low half of a harmless instruction) and `e_lfanew` at 0x3C points at the PE header. `Ok(None)`
    /// for a zImage without the stub.
    ///
    /// # Errors
    ///
    /// Those of [`PeImage::parse`] for an image that starts with `MZ`.
    pub fn efi_image(d: &[u8]) -> Result<Option<PeImage<'_>>, Error> {
        if !d.starts_with(b"MZ") {
            return Ok(None);
        }
        PeImage::parse(d).map(Some)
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

/// The kernel-size entry of a zImage's extension table (tag [`ArmZImage::TAG_KERNEL_SIZE`]).
///
/// The entry has grown: v4.15 to v5.6 hold the first two values (and state a size of 2 words for an entry of
/// 4, a mistake fixed in v5.7), v5.7 to v5.9 state 4, and v5.10 on states 6 and adds the last two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArmKernelSize {
    /// The size word as stored.
    pub words: u32,
    /// Offset from the start of the zImage of the four bytes that hold the decompressed size.
    pub piggy_size_offset: u32,
    /// The decompressed kernel's `.bss` size in bytes (`__bss_stop - __bss_start`).
    pub bss_size: u32,
    /// `TEXT_OFFSET`: the distance from the start of RAM to the kernel's text.
    pub text_offset: Option<u32>,
    /// `MALLOC_SIZE`: the heap the decompressor uses.
    pub malloc_size: Option<u32>,
}

impl ArmKernelSize {
    fn parse(d: &[u8], at: usize, words: u32, order: Endian) -> Result<Self, Error> {
        // The size 2 of v4.15 to v5.6 counts the values only; the entry still holds both.
        let values = match words {
            2 => 2,
            4.. => words - 2,
            _ => return Err(Error::OutOfRange),
        };
        let value = |i: usize| {
            let off = at.checked_add(8 + 4 * i).ok_or(Error::Truncated)?;
            u32_e(d, off, order)
        };
        let optional = |i: usize| {
            if values > u32::try_from(i).unwrap_or(u32::MAX) {
                value(i).map(Some)
            } else {
                Ok(None)
            }
        };
        Ok(Self {
            words,
            piggy_size_offset: value(0)?,
            bss_size: value(1)?,
            text_offset: optional(2)?,
            malloc_size: optional(3)?,
        })
    }

    /// The size of the decompressed kernel: the little-endian `u32` at [`Self::piggy_size_offset`] in `d`,
    /// whatever the build's byte order (`head.S` reads it a byte at a time).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when those four bytes are not all in `d`.
    pub fn inflated_size(&self, d: &[u8]) -> Result<u32, Error> {
        let at = usize::try_from(self.piggy_size_offset).map_err(|_| Error::Truncated)?;
        u32_le(d, at)
    }
}

/// A devicetree appended to a zImage (`CONFIG_ARM_APPENDED_DTB`): where it starts and how long its
/// header says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
/// and finding it without decoding is not possible. An image of v4.15 or later says where the word is:
/// [`ArmKernelSize::inflated_size`].
///
/// # Errors
///
/// [`Error::Truncated`] when `stream` is under four bytes.
pub fn arm_inflated_size(stream: &[u8]) -> Result<u32, Error> {
    let at = stream.len().checked_sub(4).ok_or(Error::Truncated)?;
    u32_le(stream, at)
}
