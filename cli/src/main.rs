//! `vmlinuxkit [--json|--text] FILE...`: prints what each file is. Read-only: it never writes, extracts,
//! decompresses, boots or executes anything.

mod args;
mod extra;
mod json;
mod text;

use args::{Command, Format};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

/// Files larger than this are refused instead of read whole; it bounds the memory the command uses.
const MAX_BYTES: u64 = 256 << 20;

const USAGE: &str = "usage: vmlinuxkit [--json|--text] FILE...\n\
prints what each Linux kernel image is (default: one JSON object per line)\n\
  --json  machine-readable output (default)\n\
  --text  human-readable output\n\
  -h, --help, -V, --version\n\
exit status: 0 all identified, 1 some file unknown, 2 error";

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    if file.metadata()?.is_dir() {
        return Err(io::Error::other("is a directory"));
    }
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("file is larger than 256 MiB"));
    }
    Ok(data)
}

fn main() -> ExitCode {
    let (format, files) = match args::parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("vmlinuxkit {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Command::Identify { format, files }) => (format, files),
        Err(msg) => {
            eprintln!("vmlinuxkit: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut unknown = false;
    let mut failed = false;
    let mut out = io::stdout().lock();
    for path in &files {
        let shown = path.to_string_lossy();
        match read_capped(Path::new(path)) {
            Ok(data) => {
                let report = vmlinuxkit::identify(&data);
                unknown |= report.kind == vmlinuxkit::Kind::Unknown;
                let line = match format {
                    Format::Json => format!("{}\n", json::render_full(&shown, &report, &data)),
                    Format::Text => text::render_full(&shown, &report, &data),
                };
                if out.write_all(line.as_bytes()).is_err() {
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("vmlinuxkit: {}: {e}", text::escape(&shown));
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(2)
    } else if unknown {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
