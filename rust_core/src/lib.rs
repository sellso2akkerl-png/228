//! Rust core primitives for BEBEBE X.
//!
//! This crate intentionally performs read-only inspection. It does not patch,
//! rewrite, unlock, or execute code from inspected archives.

use serde::Serialize;
use std::io::{Read, Seek};
use std::path::{Component, Path};

pub const MAX_ENTRIES: usize = 20_000;
pub const MAX_TOTAL_UNCOMPRESSED: u64 = 512 * 1024 * 1024;

const RESOURCE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "gif", "bmp", "svg", "xml", "json",
    "properties", "yml", "yaml", "toml", "txt", "cfg", "ini", "lang",
    "mcmeta", "ttf", "otf", "woff", "woff2", "ogg", "wav", "mp3",
];

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveEntryInfo {
    pub name: String,
    pub size: u64,
    pub is_directory: bool,
    pub is_class: bool,
    pub is_dex: bool,
    pub is_resource_candidate: bool,
    pub safe_path: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassHeader {
    pub minor_version: u16,
    pub major_version: u16,
    pub constant_pool_count: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveReport {
    pub entries_seen: usize,
    pub class_count: usize,
    pub dex_count: usize,
    pub resource_candidates: usize,
    pub unsafe_paths: usize,
    pub total_declared_uncompressed: u64,
    pub entries: Vec<ArchiveEntryInfo>,
}

pub fn is_safe_archive_path(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    let path = Path::new(name);
    if path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_))) {
        return false;
    }
    !name.split(['/', '\\']).any(|part| part == "..")
}

pub fn is_allowed_resource(name: &str) -> bool {
    let path = Path::new(name);
    let ext = match path.extension().and_then(|v| v.to_str()) {
        Some(v) => v.to_ascii_lowercase(),
        None => return false,
    };
    RESOURCE_EXTENSIONS.contains(&ext.as_str())
}

pub fn parse_class_header(bytes: &[u8]) -> Option<ClassHeader> {
    if bytes.len() < 10 || bytes.get(0..4)? != [0xCA, 0xFE, 0xBA, 0xBE] {
        return None;
    }
    Some(ClassHeader {
        minor_version: u16::from_be_bytes([bytes[4], bytes[5]]),
        major_version: u16::from_be_bytes([bytes[6], bytes[7]]),
        constant_pool_count: u16::from_be_bytes([bytes[8], bytes[9]]),
    })
}

pub fn inspect_archive<R: Read + Seek>(reader: R) -> Result<ArchiveReport, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }

    let mut report = ArchiveReport {
        entries_seen: 0,
        class_count: 0,
        dex_count: 0,
        resource_candidates: 0,
        unsafe_paths: 0,
        total_declared_uncompressed: 0,
        entries: Vec::with_capacity(archive.len()),
    };

    for index in 0..archive.len() {
        let file = archive.by_index(index).map_err(|e| format!("ZIP entry {index} failed: {e}"))?;
        let name = file.name().to_owned();
        let directory = file.is_dir();
        let safe = is_safe_archive_path(&name);
        let class_file = name.to_ascii_lowercase().ends_with(".class");
        let dex_file = name.to_ascii_lowercase().ends_with(".dex");
        let resource = !directory && safe && is_allowed_resource(&name);

        report.entries_seen += 1;
        report.total_declared_uncompressed = report.total_declared_uncompressed.saturating_add(file.size());
        report.class_count += if class_file { 1 } else { 0 };
        report.dex_count += if dex_file { 1 } else { 0 };
        report.resource_candidates += if resource { 1 } else { 0 };
        report.unsafe_paths += if !safe { 1 } else { 0 };

        if report.total_declared_uncompressed > MAX_TOTAL_UNCOMPRESSED {
            return Err(format!("Declared uncompressed size exceeds {} bytes", MAX_TOTAL_UNCOMPRESSED));
        }

        report.entries.push(ArchiveEntryInfo {
            name,
            size: file.size(),
            is_directory: directory,
            is_class: class_file,
            is_dex: dex_file,
            is_resource_candidate: resource,
            safe_path: safe,
        });
    }
    Ok(report)
}

pub fn read_class_header<R: Read>(mut reader: R) -> Result<Option<ClassHeader>, String> {
    let mut bytes = [0u8; 10];
    let mut read = 0usize;
    while read < bytes.len() {
        match reader.read(&mut bytes[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) => return Err(format!("CLASS header read failed: {e}")),
        }
    }
    Ok(parse_class_header(&bytes[..read]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(!is_safe_archive_path("../escape.txt"));
        assert!(!is_safe_archive_path("a/../../escape.txt"));
        assert!(!is_safe_archive_path("/absolute.txt"));
        assert!(!is_safe_archive_path("C:\\absolute.txt"));
        assert!(is_safe_archive_path("assets/lang/en_us.json"));
    }

    #[test]
    fn executable_extensions_are_not_resource_exports() {
        assert!(!is_allowed_resource("classes.dex"));
        assert!(!is_allowed_resource("payload.class"));
        assert!(!is_allowed_resource("nested/app.apk"));
        assert!(is_allowed_resource("assets/icon.png"));
    }

    #[test]
    fn parses_java_class_header() {
        let bytes = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 69, 0, 12];
        let header = parse_class_header(&bytes).unwrap();
        assert_eq!(header.major_version, 69);
        assert_eq!(header.constant_pool_count, 12);
    }
}
