//! Rust core primitives for BEBEBE X.
//!
//! This crate intentionally performs read-only inspection. It does not patch,
//! rewrite, unlock, or execute code from inspected archives.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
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


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItem {
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub premium: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassStringReport {
    pub class_name: String,
    pub major_version: Option<u16>,
    pub utf8_constants: Vec<String>,
    pub parse_note: String,
}

fn collect_catalog_items(value: &Value, out: &mut Vec<CatalogItem>, source: &str) {
    match value {
        Value::Array(items) => {
            for item in items { collect_catalog_items(item, out, source); }
        }
        Value::Object(map) => {
            let name = map.get("name").or_else(|| map.get("module"))
                .or_else(|| map.get("title")).and_then(Value::as_str);
            let category = map.get("category").or_else(|| map.get("type"))
                .and_then(Value::as_str);
            if let (Some(name), Some(category)) = (name, category) {
                if !name.trim().is_empty() && !category.trim().is_empty() {
                    out.push(CatalogItem {
                        name: name.to_owned(),
                        category: category.to_owned(),
                        premium: map.get("premium").and_then(Value::as_bool).unwrap_or(false),
                        hidden: map.get("hidden").and_then(Value::as_bool).unwrap_or(false),
                        description: map.get("description").and_then(Value::as_str).unwrap_or("").to_owned(),
                        source: source.to_owned(),
                    });
                }
            }
            for child in map.values() { collect_catalog_items(child, out, source); }
        }
        _ => {}
    }
}

pub fn parse_module_catalog(json: &str, source: &str) -> Result<Vec<CatalogItem>, String> {
    let value: Value = serde_json::from_str(json).map_err(|e| format!("Catalog JSON error: {e}"))?;
    let mut items = Vec::new();
    collect_catalog_items(&value, &mut items, source);
    items.sort_by(|a, b| a.category.cmp(&b.category).then(a.name.cmp(&b.name)));
    items.dedup_by(|a, b| a.category == b.category && a.name == b.name);
    Ok(items)
}

pub fn write_catalog_csv(items: &[CatalogItem], mut output: impl Write) -> Result<(), String> {
    let mut writer = csv::Writer::from_writer(&mut output);
    writer.write_record(["category", "name", "premium", "hidden", "description", "source"])
        .map_err(|e| e.to_string())?;
    for item in items {
        writer.write_record([
            item.category.as_str(), item.name.as_str(),
            if item.premium { "true" } else { "false" },
            if item.hidden { "true" } else { "false" },
            item.description.as_str(), item.source.as_str(),
        ]).map_err(|e| e.to_string())?;
    }
    writer.flush().map_err(|e| e.to_string())
}

pub fn html_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

/// Extracts only allowlisted non-executable resources. Each path is checked
/// before writing; total expanded bytes are capped independently of ZIP claims.
pub fn extract_resources<R: Read + Seek>(reader: R, output_dir: &Path) -> Result<usize, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    fs::create_dir_all(output_dir).map_err(|e| format!("Output directory error: {e}"))?;
    let root = output_dir.canonicalize().map_err(|e| format!("Output path error: {e}"))?;
    let mut written = 0usize;
    let mut total = 0u64;
    let mut buffer = [0u8; 32 * 1024];

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        let name = entry.name().to_owned();
        if entry.is_dir() || !is_safe_archive_path(&name) || !is_allowed_resource(&name) {
            continue;
        }
        let relative = Path::new(&name);
        let destination = root.join(relative);
        if !destination.starts_with(&root) {
            continue;
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Create directory failed: {e}"))?;
            let canonical_parent = parent.canonicalize().map_err(|e| format!("Parent path error: {e}"))?;
            if !canonical_parent.starts_with(&root) {
                return Err(format!("Destination escapes output directory: {name}"));
            }
        }
        let mut file = File::create(&destination).map_err(|e| format!("Create file {name}: {e}"))?;
        loop {
            let count = entry.read(&mut buffer).map_err(|e| format!("Read {name}: {e}"))?;
            if count == 0 { break; }
            total = total.saturating_add(count as u64);
            if total > MAX_TOTAL_UNCOMPRESSED {
                return Err("Resource extraction exceeds 512 MiB limit".to_owned());
            }
            file.write_all(&buffer[..count]).map_err(|e| format!("Write {name}: {e}"))?;
        }
        written += 1;
    }
    Ok(written)
}

/// Reads CONSTANT_Utf8 entries from a JVM class constant pool. This is a
/// bounded structural scan, not a complete bytecode parser or protection verdict.
pub fn inspect_class_strings(bytes: &[u8], class_name: &str) -> Result<ClassStringReport, String> {
    if bytes.len() < 10 || bytes.get(0..4) != Some(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return Err("Invalid or truncated JVM CLASS header".to_owned());
    }
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    let cp_count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut strings = Vec::new();
    let mut index = 1usize;
    while index < cp_count {
        let tag = *bytes.get(pos).ok_or("Truncated constant pool")?;
        pos += 1;
        match tag {
            1 => {
                let len_bytes = bytes.get(pos..pos + 2).ok_or("Truncated UTF8 length")?;
                let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
                pos += 2;
                let data = bytes.get(pos..pos + len).ok_or("Truncated UTF8 constant")?;
                let decoded = String::from_utf8_lossy(data).into_owned();
                if !decoded.is_empty() { strings.push(decoded); }
                pos += len;
            }
            3 | 4 => pos = pos.checked_add(4).ok_or("Constant pool offset overflow")?,
            5 | 6 => { pos = pos.checked_add(8).ok_or("Constant pool offset overflow")?; index += 1; }
            7 | 8 | 16 | 19 | 20 => pos = pos.checked_add(2).ok_or("Constant pool offset overflow")?,
            9 | 10 | 11 | 12 | 17 | 18 => pos = pos.checked_add(4).ok_or("Constant pool offset overflow")?,
            15 => pos = pos.checked_add(3).ok_or("Constant pool offset overflow")?,
            _ => return Err(format!("Unknown constant-pool tag {tag}")),
        }
        if pos > bytes.len() { return Err("Constant pool exceeds class file".to_owned()); }
        index += 1;
    }
    Ok(ClassStringReport {
        class_name: class_name.to_owned(),
        major_version: Some(major),
        utf8_constants: strings,
        parse_note: "Static constant-pool strings only; not proof of runtime behavior.".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn parses_nested_module_catalog_and_writes_csv() {
        let json = r#"{"modules":[{"name":"Aura","category":"Combat","premium":true,"description":"Test"}]}"#;
        let items = parse_module_catalog(json, "catalog.json").unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].premium);
        let mut csv = Vec::new();
        write_catalog_csv(&items, &mut csv).unwrap();
        assert!(String::from_utf8(csv).unwrap().contains("Aura"));
    }

    #[test]
    fn escapes_html_text() {
        assert_eq!(html_escape("<a&\""), "&lt;a&amp;&quot;");
    }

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
