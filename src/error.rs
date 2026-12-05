use core::fmt;

/// Why a header could not be read from the bytes given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The slice ends before a field the format requires.
    Truncated,
    /// A magic number or signature does not match.
    BadMagic,
    /// A field names a range outside the slice.
    OutOfRange,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "input ends before a required field",
            Error::BadMagic => "magic number does not match",
            Error::OutOfRange => "a field points outside the input",
        })
    }
}

impl core::error::Error for Error {}
