//! `vmlinuxkit FILE...`: prints what each file is, as one JSON object per line.

mod json;

use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

/// Files larger than this are refused rather than read whole.
const MAX_BYTES: u64 = 1 << 30;

fn read_capped(path: &str) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("file is larger than 1 GiB"));
    }
    Ok(data)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!(
            "usage: vmlinuxkit FILE...\nprints what each Linux kernel image is, as JSON, one object per line"
        );
        return ExitCode::from(2);
    }
    let mut unknown = false;
    let mut failed = false;
    let mut out = io::stdout().lock();
    for path in &args {
        match read_capped(path) {
            Ok(data) => {
                let report = vmlinuxkit::identify(&data);
                unknown |= report.kind == vmlinuxkit::Kind::Unknown;
                if writeln!(out, "{}", json::render(path, &report)).is_err() {
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("vmlinuxkit: {path}: {e}");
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
