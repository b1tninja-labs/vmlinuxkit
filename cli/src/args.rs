//! Hand-rolled argument parsing; the command takes two flags and file names.

use std::ffi::OsString;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One JSON object per line.
    Json,
    /// A short human-readable block per file.
    Text,
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Print usage and exit with status 0.
    Help,
    /// Print the version and exit with status 0.
    Version,
    /// Identify each file.
    Identify {
        /// Output format.
        format: Format,
        /// Files, in order.
        files: Vec<OsString>,
    },
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the unknown option, or saying that no file was given.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Command, String> {
    let mut format = Format::Json;
    let mut files = Vec::new();
    let mut literal = false;
    for a in args {
        // A file name need not be Unicode; an option is one of the fixed words below.
        let text = a.to_string_lossy();
        if literal || !text.starts_with('-') || text == "-" {
            files.push(a);
            continue;
        }
        match text.as_ref() {
            "--" => literal = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--json" => format = Format::Json,
            "--text" | "-t" => format = Format::Text,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if files.is_empty() {
        return Err("no file given".to_string());
    }
    Ok(Command::Identify { format, files })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Command, String> {
        parse(a.iter().map(OsString::from))
    }

    #[test]
    fn files_and_flags() {
        assert_eq!(
            p(&["a", "--text", "b"]),
            Ok(Command::Identify {
                format: Format::Text,
                files: vec!["a".into(), "b".into()]
            })
        );
        assert_eq!(
            p(&["--json", "x"]),
            Ok(Command::Identify {
                format: Format::Json,
                files: vec!["x".into()]
            })
        );
        assert_eq!(p(&["-h"]), Ok(Command::Help));
        assert_eq!(p(&["a", "-V"]), Ok(Command::Version));
    }

    #[test]
    fn dash_dash_makes_names_literal() {
        assert_eq!(
            p(&["--", "--text"]),
            Ok(Command::Identify {
                format: Format::Json,
                files: vec!["--text".into()]
            })
        );
    }

    #[test]
    fn errors() {
        assert!(p(&[]).is_err());
        assert!(p(&["--text"]).is_err());
        assert_eq!(
            p(&["--nope", "f"]),
            Err("unknown option --nope".to_string())
        );
    }
}
