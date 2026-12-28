//! What a FIT holds (`/images`) and what a UKI holds (its PE sections), as the library reads them. Listing only:
//! nothing is extracted, decompressed or hashed. The number of FIT images and the length of each string printed
//! are bounded here; a UKI's sections are bounded by the 96 that `PeImage` admits.

use crate::extra::Extra;
use crate::json::string;
use crate::text::{escape, escape_bytes};
use std::fmt::Write;
use vmlinuxkit::{Fit, FitImage, ImageData};

/// The most FIT images listed; a FIT with more says so.
pub const MAX_IMAGES: usize = 128;

/// The most bytes of one FIT string that are printed.
pub const MAX_STRING: usize = 128;

/// `s` cut to `MAX_STRING` bytes at a character boundary, and whether it was cut.
fn cut(s: &str) -> (&str, bool) {
    if s.len() <= MAX_STRING {
        return (s, false);
    }
    let mut end = MAX_STRING;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s.get(..end).unwrap_or_default(), true)
}

/// The names of an image's `ImageData` placements, which are the properties that say where the bytes are.
fn placement(d: ImageData<'_>) -> &'static str {
    match d {
        ImageData::Inline(_) => "data",
        ImageData::External { .. } => "data-offset",
        ImageData::Position { .. } => "data-position",
        ImageData::Absent => "none",
        _ => "other",
    }
}

/// The offset in `file` and the length of an image's bytes, `bytes` being a part of `file`.
fn range(file: &[u8], bytes: &[u8]) -> Option<(usize, usize)> {
    let at = bytes.as_ptr().addr().checked_sub(file.as_ptr().addr())?;
    Some((at, bytes.len()))
}

fn opt_str(o: &mut String, v: Option<&str>, cuts: &mut bool) {
    match v {
        Some(v) => {
            let (v, was) = cut(v);
            *cuts |= was;
            string(o, v);
        }
        None => o.push_str("null"),
    }
}

fn opt_hex(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |v| format!("\"{v:#x}\""))
}

fn image_json(o: &mut String, data: &[u8], i: &FitImage<'_>) {
    let mut cuts = false;
    o.push('{');
    for (key, v) in [
        ("name", Some(i.name)),
        ("type", i.image_type),
        ("os", i.os),
        ("arch", i.arch),
        ("compression", i.compression),
    ] {
        let _ = write!(o, "\"{key}\":");
        opt_str(o, v, &mut cuts);
        o.push(',');
    }
    let _ = write!(
        o,
        "\"load\":{},\"entry\":{},\"placement\":\"{}\"",
        opt_hex(i.load),
        opt_hex(i.entry),
        placement(i.data)
    );
    match i.data().map(|b| range(data, b)) {
        Ok(Some((at, len))) => {
            let _ = write!(o, ",\"offset\":{at},\"size\":{len}");
        }
        Ok(None) => o.push_str(",\"offset\":null,\"size\":null"),
        Err(e) => {
            o.push_str(",\"offset\":null,\"size\":null,\"data_issue\":");
            string(o, &e.to_string());
        }
    }
    if cuts {
        o.push_str(",\"strings_truncated\":true");
    }
    o.push('}');
}

fn fit_json(o: &mut String, data: &[u8], fit: &Fit<'_>) {
    o.push_str(",\"fit\":{\"default\":");
    let mut cuts = false;
    match fit.default_name() {
        Ok(v) => opt_str(o, v, &mut cuts),
        Err(e) => {
            o.push_str("null,\"default_issue\":");
            string(o, &e.to_string());
        }
    }
    o.push_str(",\"images\":[");
    let mut images = fit.images();
    for (n, i) in images.by_ref().take(MAX_IMAGES).enumerate() {
        if n > 0 {
            o.push(',');
        }
        match i {
            Ok(i) => image_json(o, data, &i),
            Err(e) => {
                o.push_str("{\"issue\":");
                string(o, &e.to_string());
                o.push('}');
            }
        }
    }
    let _ = write!(o, "],\"images_truncated\":{}}}", images.next().is_some());
}

/// Writes the `fit` and `uki` members, each only when the image is one.
pub fn json(o: &mut String, extra: &Extra<'_>, data: &[u8]) {
    if let Some(fit) = &extra.fit {
        fit_json(o, data, fit);
    }
    if let Some(uki) = &extra.uki {
        let _ = write!(
            o,
            ",\"uki\":{{\"profiles\":{},\"sections\":[",
            uki.profile_count()
        );
        for (n, s) in uki.sections().enumerate() {
            o.push_str(if n == 0 { "{\"name\":" } else { ",{\"name\":" });
            string(o, &String::from_utf8_lossy(s.name()));
            let _ = write!(
                o,
                ",\"offset\":{},\"size\":{},\"virtual_size\":{}}}",
                s.file_offset,
                s.data.len(),
                s.header.virtual_size
            );
        }
        o.push_str("]}");
    }
}

fn shown(s: &str) -> String {
    let (s, was) = cut(s);
    let mut o = escape(s);
    if was {
        o.push_str(" (truncated)");
    }
    o
}

fn fit_text(o: &mut String, data: &[u8], fit: &Fit<'_>) {
    match fit.default_name() {
        Ok(Some(v)) => {
            let _ = writeln!(o, "  FIT default configuration: {}", shown(v));
        }
        Ok(None) => {}
        Err(e) => {
            let _ = writeln!(o, "  warning: FIT default configuration: {e}");
        }
    }
    let mut images = fit.images();
    for i in images.by_ref().take(MAX_IMAGES) {
        let i = match i {
            Ok(i) => i,
            Err(e) => {
                let _ = writeln!(o, "  warning: FIT image: {e}");
                continue;
            }
        };
        let _ = write!(o, "  FIT image {}:", shown(i.name));
        for v in [i.image_type, i.os, i.arch, i.compression]
            .into_iter()
            .flatten()
        {
            let _ = write!(o, " {}", shown(v));
        }
        if let Some(a) = i.load {
            let _ = write!(o, ", load {a:#x}");
        }
        if let Some(a) = i.entry {
            let _ = write!(o, ", entry {a:#x}");
        }
        match i.data().map(|b| range(data, b)) {
            Ok(Some((at, len))) => {
                let _ = writeln!(o, ", {len} bytes at {at:#x} ({})", placement(i.data));
            }
            Ok(None) => o.push('\n'),
            Err(e) => {
                let _ = writeln!(o, ", data ({}): {e}", placement(i.data));
            }
        }
    }
    if images.next().is_some() {
        let _ = writeln!(
            o,
            "  warning: FIT: only the first {MAX_IMAGES} images are listed"
        );
    }
}

/// Writes the lines that list a FIT's images and a UKI's sections.
pub fn text(o: &mut String, extra: &Extra<'_>, data: &[u8]) {
    if let Some(fit) = &extra.fit {
        fit_text(o, data, fit);
    }
    if let Some(uki) = &extra.uki {
        let _ = writeln!(o, "  UKI profiles: {}", uki.profile_count());
        for s in uki.sections() {
            let _ = writeln!(
                o,
                "  UKI section {}: {} bytes at {:#x}, virtual size {}",
                escape_bytes(s.name()),
                s.data.len(),
                s.file_offset,
                s.header.virtual_size
            );
        }
    }
}
