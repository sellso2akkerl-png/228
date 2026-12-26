//! Rust core primitives for BEBEBE X.
//!
//! This crate intentionally performs read-only inspection. It does not patch,
//! rewrite, unlock, or execute code from inspected archives.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use aho_corasick::AhoCorasick;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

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
    pub is_dll: bool,
    pub is_nested_archive: bool,
    pub is_manifest: bool,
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
    pub dll_count: usize,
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
        dll_count: 0,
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
        let dll_file = name.to_ascii_lowercase().ends_with(".dll");
        let lower_name = name.to_ascii_lowercase();
        let nested_archive = lower_name.ends_with(".jar") || lower_name.ends_with(".zip");
        let manifest = lower_name == "meta-inf/manifest.mf";
        let resource = !directory && safe && is_allowed_resource(&name);

        report.entries_seen += 1;
        report.total_declared_uncompressed = report.total_declared_uncompressed.saturating_add(file.size());
        report.class_count += if class_file { 1 } else { 0 };
        report.dex_count += if dex_file { 1 } else { 0 };
        report.dll_count += if dll_file { 1 } else { 0 };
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
            is_dll: dll_file,
            is_nested_archive: nested_archive,
            is_manifest: manifest,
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
    if out.len() >= 5_000 { return; }
    match value {
        Value::Array(items) => {
            for item in items { if out.len() >= 5_000 { break; } collect_catalog_items(item, out, source); }
        }
        Value::Object(map) => {
            let name = map.get("name").or_else(|| map.get("module"))
                .or_else(|| map.get("title")).and_then(Value::as_str);
            let category = map.get("category").or_else(|| map.get("type"))
                .and_then(Value::as_str);
            if let (Some(name), Some(category)) = (name, category) {
                let name=name.trim();
                let category=category.trim();
                if !name.is_empty() && name.len()<=256 && !category.is_empty() && category.len()<=128 {
                    let description=map.get("description").and_then(Value::as_str).unwrap_or("");
                    let description:String=description.chars().take(4096).collect();
                    out.push(CatalogItem {
                        name: name.to_owned(),
                        category: category.to_owned(),
                        premium: map.get("premium").and_then(Value::as_bool).unwrap_or(false),
                        hidden: map.get("hidden").and_then(Value::as_bool).unwrap_or(false),
                        description,
                        source: source.chars().take(512).collect(),
                    });
                }
            }
            for child in map.values() { if out.len() >= 5_000 { break; } collect_catalog_items(child, out, source); }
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


#[derive(Debug, Clone, Serialize)]
pub struct ModuleEvidence {
    pub item: CatalogItem,
    pub status: String,
    pub path_matches: Vec<String>,
    pub text_matches: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleInventorySummary {
    pub json_scanned: usize,
    pub json_oversized: usize,
    pub json_errors: usize,
    pub java_scanned: usize,
    pub java_oversized: usize,
    pub java_errors: usize,
    pub catalog_items: usize,
    pub matched_by_path: usize,
    pub matched_by_text_only: usize,
    pub no_evidence: usize,
    pub heuristic_categories: BTreeMap<String, Vec<String>>,
    pub premium_count: usize,
    pub hidden_count: usize,
    pub entries: Vec<ModuleEvidence>,
}

fn collect_files_limited(dir: &Path, extension: &str, out: &mut Vec<PathBuf>, limit: usize) -> Result<(), String> {
    if out.len() >= limit { return Ok(()); }
    let entries = fs::read_dir(dir).map_err(|e| format!("Read directory {}: {e}", dir.display()))?;
    for entry in entries {
        if out.len() >= limit { break; }
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_symlink() { continue; }
        let path = entry.path();
        if kind.is_dir() {
            collect_files_limited(&path, extension, out, limit)?;
        } else if kind.is_file() && path.extension().and_then(|v| v.to_str())
            .map(|v| v.eq_ignore_ascii_case(extension)).unwrap_or(false) {
            out.push(path);
        }
    }
    Ok(())
}



#[derive(Debug,Clone,Serialize)]
pub struct ClassGraphSummary{
    pub classes_parsed:usize,pub classes_with_errors:usize,pub methods:usize,
    pub invocation_sites:usize,pub internal_method_links:usize,pub unresolved_method_links:usize,
    pub entry_point_candidates:usize,pub method_index_truncated:bool,pub api_families:BTreeMap<String,usize>,
    pub methods_with_code:usize,pub methods_with_incomplete_cfg:usize,pub total_basic_blocks:usize,
    pub total_branches:usize,pub total_conditional_branches:usize,pub total_switches:usize,
    pub invalid_branch_targets:usize,
    pub total_exception_handlers:usize,pub valid_exception_handlers:usize,pub invalid_exception_ranges:usize,
    pub total_exception_edges:usize,
    pub methods_with_complete_stack_analysis:usize,
    pub total_stack_underflows:usize,
    pub max_observed_stack_height:usize,
}

/// Resolves a symbolic method reference through the indexed superclass and
/// interface hierarchy. This is a static declaration lookup, not virtual dispatch.
fn method_declared_in_hierarchy(
    owner: &str,
    name: &str,
    descriptor: &str,
    hierarchy: &HashMap<String, Vec<String>>,
    methods: &HashSet<String>,
) -> bool {
    let mut pending = hierarchy.get(owner).cloned().unwrap_or_default();
    let mut visited = HashSet::new();
    while let Some(parent) = pending.pop() {
        if !visited.insert(parent.clone()) { continue; }
        let key = format!("{parent}#{name}{descriptor}");
        if methods.contains(&key) { return true; }
        if let Some(next) = hierarchy.get(&parent) {
            pending.extend(next.iter().cloned());
        }
    }
    false
}

fn csv_quote(value:&str)->String{
    let mut out=String::from("\"");
    for ch in value.chars(){if ch=='"'{out.push('"');}out.push(ch);}
    out.push('"');out
}

/// Conservative name-only candidate filter; constructors and class initializers
/// are deliberately excluded because they are not application entry points.
fn is_entry_point_name_candidate(name: &str) -> bool {
    matches!(name,
        "main" | "premain" | "agentmain" |
        "onInitialize" | "onEnable" | "onDisable" | "onCreate"
    )
}

/// Classifies direct JVM invocation references into broad API families.
/// Exact owner checks are used for native loading to avoid treating every method
/// named "load" as a native-library operation.
fn classify_invocation_family(owner: &str, name: &str) -> &'static str {
    let owner = owner.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    if owner.contains("reflect") || owner.contains("methodhandles") || name.contains("forname") {
        "reflection/dynamic"
    } else if owner.contains("classloader") || owner.contains("dexclassloader")
        || name.contains("defineclass") || name == "loadclass" {
        "dynamic loading"
    } else if owner.contains("android/os/debug") || name == "isdebuggerconnected"
        || owner.contains("managementfactory") {
        "debugger/runtime"
    } else if owner.contains("messagedigest") || name.contains("signature") || name.contains("checksum") {
        "integrity/digest"
    } else if owner.contains("javax/crypto") || (name == "getinstance" && owner.contains("key")) {
        "cryptography"
    } else if (owner == "java/lang/system" && (name == "load" || name == "loadlibrary"))
        || (owner == "java/lang/runtime" && (name == "load" || name == "loadlibrary")) {
        "native loading"
    } else if owner.contains("java/net") || owner.contains("okhttp")
        || owner.contains("retrofit") || owner.contains("socket") {
        "network"
    } else {
        "other"
    }
}

pub fn analyze_class_directory_graph(root:&Path)->Result<ClassGraphSummary,String>{
    let mut asm_csv=String::from("file,class_name,major_version,super_name,interfaces,fields,methods,status\n");
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Analysis directory does not exist".to_owned());}
    let mut files=Vec::new();collect_files_limited(&root,"class",&mut files,20_000)?;
    let mut total=0u64;let mut methods_set=HashSet::new();let mut class_hierarchy=HashMap::<String,Vec<String>>::new();let mut method_index_truncated=false;
    let mut summary=ClassGraphSummary{classes_parsed:0,classes_with_errors:0,methods:0,invocation_sites:0,internal_method_links:0,unresolved_method_links:0,entry_point_candidates:0,method_index_truncated:false,api_families:BTreeMap::new(),methods_with_code:0,methods_with_incomplete_cfg:0,total_basic_blocks:0,total_branches:0,total_conditional_branches:0,total_switches:0,invalid_branch_targets:0,total_exception_handlers:0,valid_exception_handlers:0,invalid_exception_ranges:0,total_exception_edges:0,methods_with_complete_stack_analysis:0,total_stack_underflows:0,max_observed_stack_height:0};
    let mut class_lines=Vec::new();let mut entry_lines=Vec::new();
    for file in &files{
        let size=match fs::metadata(file){Ok(v)=>v.len(),Err(_)=>{summary.classes_with_errors+=1;continue;}};
        if size>8*1024*1024{summary.classes_with_errors+=1;continue;}
        total=total.saturating_add(size);if total>MAX_TOTAL_UNCOMPRESSED{break;}
        let data=match fs::read(file){Ok(v)=>v,Err(_)=>{summary.classes_with_errors+=1;continue;}};
        let class=match inspect_class_structure(&data){Ok(v)=>v,Err(_)=>{summary.classes_with_errors+=1;continue;}};
        summary.classes_parsed+=1;summary.methods+=class.methods.len();
        let mut parents=Vec::new();
        if let Some(parent)=class.super_name.as_ref(){parents.push(parent.clone());}
        parents.extend(class.interfaces.iter().cloned());
        class_hierarchy.insert(class.class_name.clone(),parents);
        if class_lines.len()<10_000{class_lines.push(format!("{} extends {} implements {}",class.class_name,class.super_name.as_deref().unwrap_or("<none>"),class.interfaces.join(", ")));}
        let relative=file.strip_prefix(&root).unwrap_or(file).to_string_lossy();
        asm_csv.push_str(&format!("{},{},{},{},{},{},{},OK\n",
            csv_quote(&relative),csv_quote(&class.class_name),class.major_version,
            csv_quote(class.super_name.as_deref().unwrap_or("")),
            csv_quote(&class.interfaces.join("|")),class.fields_count,class.methods_count));
        for method in &class.methods{
            if let Some(cfg)=&method.control_flow {
                summary.methods_with_code+=1;
                summary.methods_with_incomplete_cfg+=usize::from(!cfg.complete);
                summary.total_basic_blocks=summary.total_basic_blocks.saturating_add(cfg.basic_block_count);
                summary.total_branches=summary.total_branches.saturating_add(cfg.branch_count);
                summary.total_conditional_branches=summary.total_conditional_branches.saturating_add(cfg.conditional_branch_count);
                summary.total_switches=summary.total_switches.saturating_add(cfg.switch_count);
                summary.invalid_branch_targets=summary.invalid_branch_targets.saturating_add(cfg.invalid_branch_targets);
                summary.total_exception_handlers=summary.total_exception_handlers.saturating_add(cfg.exception_handler_count);
                summary.valid_exception_handlers=summary.valid_exception_handlers.saturating_add(cfg.valid_exception_handlers);
                summary.invalid_exception_ranges=summary.invalid_exception_ranges.saturating_add(cfg.invalid_exception_ranges);
                summary.total_exception_edges=summary.total_exception_edges.saturating_add(cfg.exception_edge_count);
                summary.methods_with_complete_stack_analysis=summary.methods_with_complete_stack_analysis.saturating_add(usize::from(cfg.stack_analysis_complete));
                summary.total_stack_underflows=summary.total_stack_underflows.saturating_add(cfg.stack_underflow_count);
                summary.max_observed_stack_height=summary.max_observed_stack_height.max(cfg.max_stack_height);
            }
            if methods_set.len()<200_000 {
                methods_set.insert(format!("{}#{}{}",class.class_name,method.name,method.descriptor));
            } else {
                method_index_truncated=true;
            }
            if is_entry_point_name_candidate(&method.name){
                summary.entry_point_candidates+=1;
                if entry_lines.len()<10_000{entry_lines.push(format!("{}#{}{} [name heuristic]",class.class_name,method.name,method.descriptor));}
            }
        }
    }
    let mut method_lines=Vec::new();let mut api_lines=BTreeMap::<String,Vec<String>>::new();
    let mut edge_samples=0usize;
    let mut second_pass_total=0u64;
    for file in &files{
        let size=match fs::metadata(file){Ok(v)=>v.len(),Err(_)=>continue};
        if size>8*1024*1024{continue;}
        second_pass_total=second_pass_total.saturating_add(size);
        if second_pass_total>MAX_TOTAL_UNCOMPRESSED{break;}
        let data=match fs::read(file){Ok(v)=>v,Err(_)=>continue};
        let class=match inspect_class_structure(&data){Ok(v)=>v,Err(_)=>continue};
        for method in &class.methods{
            let source=format!("{}#{}{}",class.class_name,method.name,method.descriptor);
            for target in &method.invocations{
                summary.invocation_sites+=1;
                if target.kind!="invokedynamic"{
                    let key=format!("{}#{}{}",target.owner,target.name,target.descriptor);
                    if methods_set.contains(&key)
                        || method_declared_in_hierarchy(&target.owner,&target.name,&target.descriptor,&class_hierarchy,&methods_set) {
                        summary.internal_method_links+=1;
                    } else {
                        summary.unresolved_method_links+=1;
                    }
                }
                let family=classify_invocation_family(&target.owner,&target.name);
                *summary.api_families.entry(family.to_owned()).or_insert(0)+=1;
                if family!="other"{
                    let bucket=api_lines.entry(family.to_owned()).or_default();
                    if bucket.len()<100{bucket.push(format!("{source} -> {}#{}{}",target.owner,target.name,target.descriptor));}
                }
                if edge_samples<100_000{method_lines.push(format!("{source} -> {}#{}{} [{}]",target.owner,target.name,target.descriptor,target.kind));edge_samples+=1;}
            }
        }
    }
    summary.method_index_truncated=method_index_truncated;
    let mut method_report=format!("RUST JVM METHOD INVOCATION MAP\nClasses parsed: {}\nClasses with errors: {}\nMethods: {}\nMethods with Code: {}\nMethods with incomplete CFG: {}\nBasic blocks (structural): {}\nBranches: {}\nConditional branches: {}\nSwitch instructions: {}\nInvalid branch targets: {}\nException table entries: {}\nValid exception handlers: {}\nInvalid exception ranges: {}\nConservative exception edges: {}\nDirect invocation sites: {}\nResolved internal method links: {}\nUnresolved/external links: {}\nMethod index truncated at 200,000: {}\n\n",
        summary.classes_parsed,summary.classes_with_errors,summary.methods,summary.methods_with_code,summary.methods_with_incomplete_cfg,summary.total_basic_blocks,summary.total_branches,summary.total_conditional_branches,summary.total_switches,summary.invalid_branch_targets,summary.total_exception_handlers,summary.valid_exception_handlers,summary.invalid_exception_ranges,summary.total_exception_edges,summary.invocation_sites,summary.internal_method_links,summary.unresolved_method_links,summary.method_index_truncated);
    for line in &method_lines{method_report.push_str(line);method_report.push('\n');}
    let mut class_report=format!("RUST CLASS MAP\nClasses parsed: {}\n\n",summary.classes_parsed);
    for line in &class_lines{class_report.push_str(line);class_report.push('\n');}
    let mut api_report=String::from("RUST API FAMILY MAP\nCounts are direct bytecode invocation-site heuristics.\n\n");
    for (family,count) in &summary.api_families{
        api_report.push_str(&format!("{family}: {count}\n"));
        if let Some(samples)=api_lines.get(family){for sample in samples{api_report.push_str("  ");api_report.push_str(sample);api_report.push('\n');}}
    }
    let mut entry_report=format!("ENTRY-POINT CANDIDATES (NAME HEURISTICS)\nCandidates: {}\nNot proof of reachability or execution.\n\n",summary.entry_point_candidates);
    for line in &entry_lines{entry_report.push_str(line);entry_report.push('\n');}
    let coverage=format!("RUST BYTECODE COVERAGE\nCLASS files found: {}\nParsed: {}\nParse/size/read errors: {}\nMethods: {}\nMethods with Code: {}\nMethods with incomplete CFG: {}\nStructural basic blocks: {}\nBranches: {}\nConditional branches: {}\nSwitch instructions: {}\nInvalid branch targets: {}\nException table entries: {}\nValid exception handlers: {}\nInvalid exception ranges: {}\nConservative exception edges: {}\nInvocation sites: {}\n\nLimits: 20,000 CLASS files, 8 MiB each, 512 MiB aggregate input.\nCFG is a bounded structural pass over instruction lengths and branch offsets; it is not verifier-grade and does not establish semantic reachability. Exception ranges are validated against decoded instruction boundaries; protected blocks receive conservative handler edges. This is structural, not verifier-grade, and does not model which individual instructions can throw. Invalid targets and incomplete decoding are counted. Stack-height analysis covers a bounded stack-slot subset, conditional and unconditional branches, tableswitch/lookupswitch targets, equal-height merges, local/array operations, exception-handler entry heights, direct invocation effects, and field access effects when constant-pool descriptors resolve. It does not perform JVM type verification; category-2 arithmetic/stack operations, jsr/ret, unresolved calls/fields and verifier-grade frame semantics remain unsupported. Direct invocation links remain symbolic; reflection, bootstrap handles, indirect dispatch and runtime-generated calls are not fully resolved.\n",
        files.len(),summary.classes_parsed,summary.classes_with_errors,summary.methods,summary.methods_with_code,summary.methods_with_incomplete_cfg,summary.total_basic_blocks,summary.total_branches,summary.total_conditional_branches,summary.total_switches,summary.invalid_branch_targets,summary.total_exception_handlers,summary.valid_exception_handlers,summary.invalid_exception_ranges,summary.total_exception_edges,summary.invocation_sites);
    fs::write(root.join("asm_analysis.csv"),asm_csv).map_err(|e|e.to_string())?;
    fs::write(root.join("protection_method_map.txt"),method_report).map_err(|e|e.to_string())?;
    fs::write(root.join("protection_class_map.txt"),class_report).map_err(|e|e.to_string())?;
    fs::write(root.join("protection_api_map.txt"),api_report).map_err(|e|e.to_string())?;
    fs::write(root.join("protection_entry_points.txt"),entry_report).map_err(|e|e.to_string())?;
    fs::write(root.join("protection_coverage_report.txt"),coverage).map_err(|e|e.to_string())?;
    Ok(summary)
}

/// Conservative class-name heuristic. This flags very short or visually
/// ambiguous simple names, but does not claim that a class is obfuscated.
fn is_obfuscated_class_name(internal_name: &str) -> bool {
    let simple = internal_name.rsplit('/').next().unwrap_or(internal_name);
    let simple = simple.rsplit('$').next().unwrap_or(simple);
    let chars: Vec<char> = simple.chars().collect();
    if chars.is_empty() { return false; }
    chars.len() <= 2
        || (chars.len() <= 4 && chars.iter().all(|ch| "IlO0_123456789".contains(*ch)))
}

/// Static protection indicators over extracted CLASS files. Method-level invocation
/// analysis is performed by analyze_class_directory_graph; this string scan remains heuristic.
pub fn scan_class_directory_protection(root: &Path) -> Result<ProtectionScanReport, String> {
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut class_files = Vec::new();
    collect_files_limited(&root, "class", &mut class_files, 20_000)?;
    let mut report = ProtectionScanReport {
        classes_scanned: 0,
        classes_with_parse_errors: 0,
        indicators: INDICATOR_RULES.iter().map(|(category, _)| ProtectionIndicator {
            category: (*category).to_owned(), matching_classes: 0, matched_strings: Vec::new()
        }).collect(),
        limitations: vec![
            "Protection indicators are heuristic matches against CLASS constant-pool UTF-8 strings; they are not proof that a feature is active.".to_owned(),
            "JVM bytecode analysis records direct calls, bounded control-flow structure and partial stack-height dataflow; it does not prove runtime reachability.".to_owned(),
            "Reflection targets, invokedynamic bootstrap handles, runtime-generated code and indirect dispatch are not fully resolved.".to_owned(),
            "DEX bytecode, native machine code, runtime state and remote components are outside this report.".to_owned(),
            "No matching string or invocation does not prove that a protection feature is absent.".to_owned(),
            "The scan is bounded to 20,000 CLASS files, 8 MiB per file and 512 MiB total input.".to_owned(),
        ],
    };
    let mut total_read = 0u64;
    let mut obfuscated_names = 0usize;
    for file in class_files {
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        if metadata.len() > 8 * 1024 * 1024 { report.classes_with_parse_errors += 1; continue; }
        total_read = total_read.saturating_add(metadata.len());
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            report.limitations.push("Scan stopped at the 512 MiB total input limit.".to_owned());
            break;
        }
        let relative = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let bytes = match fs::read(&file) {
            Ok(value) => value,
            Err(_) => { report.classes_with_parse_errors += 1; continue; }
        };
        let parsed = match inspect_class_strings(&bytes, &relative) {
            Ok(value) => value,
            Err(_) => { report.classes_with_parse_errors += 1; continue; }
        };
        report.classes_scanned += 1;
        let joined = parsed.utf8_constants.join("\\n").to_ascii_lowercase();
        for (indicator, (_, needles)) in report.indicators.iter_mut().zip(INDICATOR_RULES.iter()) {
            let matched: Vec<&str> = needles.iter().copied().filter(|needle| joined.contains(&needle.to_ascii_lowercase())).collect();
            if !matched.is_empty() {
                indicator.matching_classes += 1;
                for needle in matched {
                    if indicator.matched_strings.len() < 12 && !indicator.matched_strings.iter().any(|v| v == needle) {
                        indicator.matched_strings.push((*needle).to_owned());
                    }
                }
            }
        }
        // Use the declared JVM class name, not the archive path: obfuscators
        // may relocate classes or leave misleading filenames behind.
        if is_obfuscated_class_name(&parsed.class_name) {
            obfuscated_names += 1;
        }
    }
    report.indicators.push(ProtectionIndicator {
        category: "obfuscated_class_names".to_owned(),
        matching_classes: obfuscated_names, matched_strings: Vec::new(),
    });
    let mut output = Vec::new();
    write_protection_report(&report, &mut output)?;
    output.extend_from_slice(format!("\nShort/ambiguous CLASS filenames: {}\n", obfuscated_names).as_bytes());
    fs::write(root.join("protection_rust_report.txt"), output).map_err(|e| e.to_string())?;
    Ok(report)
}


/// Bounded, symlink-skipping file inventory used by directory analysis/export.
fn collect_all_files(root: &Path, limit: usize) -> Result<Vec<PathBuf>, String> {
    fn visit(dir: &Path, out: &mut Vec<PathBuf>, limit: usize) -> Result<(), String> {
        if out.len() >= limit { return Ok(()); }
        for item in fs::read_dir(dir).map_err(|e| e.to_string())? {
            if out.len() >= limit { break; }
            let item = item.map_err(|e| e.to_string())?;
            let kind = item.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() { continue; }
            let path = item.path();
            if kind.is_dir() { visit(&path, out, limit)?; }
            else if kind.is_file() { out.push(path); }
        }
        Ok(())
    }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    visit(&root, &mut out, limit)?;
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryAnalysisSummary {
    pub files: usize, pub class_files: usize, pub java_variants: usize,
    pub best_java_files: usize, pub jars: usize, pub xml: usize, pub json: usize,
    pub resources: usize, pub java_methods_estimate: usize, pub java_fields_estimate: usize,
    pub packages: Vec<String>, pub total_bytes: u64, pub report: String,
}

pub fn analyze_directory_reports(root: &Path) -> Result<DirectoryAnalysisSummary, String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let files = collect_all_files(&root, 100_000)?;
    let ext = |p: &Path| p.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    let count = |e: &str| files.iter().filter(|p| ext(p) == e).count();
    let class_files = count("class");
    let java: Vec<PathBuf> = files.iter().filter(|p| ext(p) == "java").cloned().collect();
    let best_root = root.join("decompiled_best");
    let best: Vec<PathBuf> = if best_root.is_dir() {
        collect_all_files(&best_root, 100_000)?.into_iter().filter(|p| ext(p) == "java").collect()
    } else { Vec::new() };
    let java_files = if best_root.is_dir() { &best } else { &java };
    let mut packages = std::collections::BTreeSet::new();
    let mut methods = 0usize;
    let mut fields = 0usize;
    let mut java_bytes = 0u64;
    for path in java_files {
        let meta = match fs::metadata(path) { Ok(v) => v, Err(_) => continue };
        if meta.len() > 5_000_000 { continue; }
        java_bytes=java_bytes.saturating_add(meta.len());
        if java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let source = match fs::read_to_string(path) { Ok(v) => v, Err(_) => continue };
        for line in source.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("package ") {
                if let Some(name) = rest.split(';').next() { packages.insert(name.trim().to_owned()); }
            }
            if t.contains('(') && t.contains(')') && t.contains('{') && !t.starts_with("//") && !t.starts_with('*') { methods += 1; }
            if t.ends_with(';') && !t.contains('(') && !t.starts_with("import ") && !t.starts_with("package ") { fields += 1; }
        }
    }
    let jars = count("jar");
    let xml = count("xml");
    let json = count("json");
    let resource_exts = ["png","jpg","jpeg","webp","gif","bmp","webm","mp3","ogg","wav","ttf","otf","properties","txt","html","css","smali","dex","so","arsc"];
    let resources = files.iter().filter(|p| resource_exts.contains(&ext(p).as_str())).count();
    let total_bytes = files.iter().filter_map(|p| fs::metadata(p).ok().map(|m| m.len())).fold(0u64,u64::saturating_add);
    let mut report = format!("РАСШИРЕННАЯ СТАТИСТИКА BEBEBE X\n\nВсего файлов: {}\nCLASS-файлов: {}\nВсего Java-вариантов от движков: {}\nФайлов в decompiled_best: {}\nJAR-библиотек: {}\nПакетов Java: {}\nМетодов (оценка): {}\nПолей (оценка): {}\nXML: {}\nJSON: {}\nДругих ресурсов: {}\nОбщий размер: {} МБ\n\nПАКЕТЫ:\n",
        files.len(), class_files, java.len(), best.len(), jars, packages.len(), methods, fields, xml, json, resources, total_bytes/1024/1024);
    for p in packages.iter().take(200) { report.push_str(p); report.push('\n'); }
    report.push_str("\nБИБЛИОТЕКИ:\n");
    for p in files.iter().filter(|p| ext(p)=="jar").take(100) {
        report.push_str(&p.strip_prefix(&root).unwrap_or(p).to_string_lossy()); report.push('\n');
    }
    fs::write(root.join("statistics_report.txt"), &report).map_err(|e| e.to_string())?;
    let mut dep = format!("АНАЛИЗ ЗАВИСИМОСТЕЙ\n\nCLASS-файлов: {}\nJAR-библиотек: {}\n\nНАЙДЕННЫЕ JAR:\n", class_files, jars);
    let mut package_paths = std::collections::BTreeSet::new();
    for p in files.iter().filter(|p| ext(p)=="jar") {
        dep.push_str(&p.strip_prefix(&root).unwrap_or(p).to_string_lossy()); dep.push('\n');
    }
    dep.push_str("\nПАКЕТЫ:\n");
    for p in files.iter().filter(|p| ext(p)=="class") {
        if let Some(parent) = p.parent().and_then(|v| v.strip_prefix(&root).ok()) {
            package_paths.insert(parent.to_string_lossy().replace("/", ".").replace("\\", "."));
        }
    }
    for p in package_paths.iter().take(250) { dep.push_str(p); dep.push('\n'); }
    fs::write(root.join("dependency_report.txt"), dep).map_err(|e| e.to_string())?;
    Ok(DirectoryAnalysisSummary { files:files.len(),class_files,java_variants:java.len(),best_java_files:best.len(),jars,xml,json,resources,java_methods_estimate:methods,java_fields_estimate:fields,packages:packages.into_iter().take(200).collect(),total_bytes,report })
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryCompareSummary { pub added: usize, pub removed: usize, pub changed: usize, pub report: String }

pub fn compare_directories(first: &Path, second: &Path, report_dir: &Path) -> Result<DirectoryCompareSummary,String> {
    use sha2::{Digest,Sha256};
    fn map_files(root:&Path)->Result<BTreeMap<String,PathBuf>,String>{
        let root=root.canonicalize().map_err(|e|e.to_string())?;
        let mut map=BTreeMap::new();
        for p in collect_all_files(&root,100_000)? {
            let rel=p.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&rel) { continue; }
            map.insert(rel,p);
        }
        Ok(map)
    }
    fn digest(path:&Path)->Result<[u8;32],String>{
        let mut h=Sha256::new(); let mut f=File::open(path).map_err(|e|e.to_string())?;
        let mut buf=[0u8;65536];
        loop { let n=f.read(&mut buf).map_err(|e|e.to_string())?; if n==0{break;} h.update(&buf[..n]); }
        Ok(h.finalize().into())
    }
    let a=map_files(first)?; let b=map_files(second)?;
    let added:Vec<_>=b.keys().filter(|k|!a.contains_key(*k)).cloned().collect();
    let removed:Vec<_>=a.keys().filter(|k|!b.contains_key(*k)).cloned().collect();
    let size_a=a.values().chain(b.values()).try_fold(0u64,|sum,p|fs::metadata(p).ok().map(|m|sum.saturating_add(m.len()))).ok_or("Unable to read comparison file metadata")?;
    if size_a>MAX_TOTAL_UNCOMPRESSED.saturating_mul(2){return Err("Directory comparison exceeds aggregate input limit".to_owned());}
    let mut changed=Vec::new();
    for (name,pa) in &a { if let Some(pb)=b.get(name) {
        let ma=fs::metadata(pa).map_err(|e|e.to_string())?; let mb=fs::metadata(pb).map_err(|e|e.to_string())?;
        if ma.len()!=mb.len() || digest(pa)?!=digest(pb)? { changed.push(name.clone()); }
    }}
    let mut report=format!("СРАВНЕНИЕ АРХИВОВ\n\nДобавлено: {}\nУдалено: {}\nИзменено: {}\n\nДОБАВЛЕННЫЕ ФАЙЛЫ:\n",added.len(),removed.len(),changed.len());
    for x in added.iter().take(200){report.push_str(&format!("+ {x}\n"));}
    report.push_str("\nУДАЛЁННЫЕ ФАЙЛЫ:\n"); for x in removed.iter().take(200){report.push_str(&format!("- {x}\n"));}
    report.push_str("\nИЗМЕНЁННЫЕ ФАЙЛЫ:\n"); for x in changed.iter().take(200){report.push_str(&format!("* {x}\n"));}
    fs::create_dir_all(report_dir).map_err(|e|e.to_string())?;
    fs::write(report_dir.join("compare_report.txt"),&report).map_err(|e|e.to_string())?;
    Ok(DirectoryCompareSummary{added:added.len(),removed:removed.len(),changed:changed.len(),report})
}


fn copy_recovery_file(src:&Path, src_root:&Path, dest_root:&Path, total:&mut u64, count:&mut usize)->Result<(),String>{
    let relative=src.strip_prefix(src_root).map_err(|e|e.to_string())?;
    let name=relative.to_string_lossy().replace('\\',"/");
    if !is_safe_archive_path(&name){return Err(format!("Unsafe recovered path: {name}"));}
    let dest=dest_root.join(relative);
    if let Some(parent)=dest.parent(){
        fs::create_dir_all(parent).map_err(|e|e.to_string())?;
        let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
        let canonical_root=dest_root.canonicalize().map_err(|e|e.to_string())?;
        if !canonical_parent.starts_with(&canonical_root){return Err("Recovered path escapes output".to_owned());}
    }
    let size=fs::metadata(src).map_err(|e|e.to_string())?.len();
    *total=total.saturating_add(size);*count+=1;
    if *count>MAX_ENTRIES||*total>MAX_TOTAL_UNCOMPRESSED{return Err("Recovered project exceeds file or size limits".to_owned());}
    fs::copy(src,&dest).map_err(|e|format!("Copy {name}: {e}"))?;
    Ok(())
}

pub fn create_recovered_project(root:&Path)->Result<serde_json::Value,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Analysis directory does not exist".to_owned());}
    let project=root.join("recovered_project");
    if project.exists(){fs::remove_dir_all(&project).map_err(|e|e.to_string())?;}
    let all=collect_all_files(&root,100_000)?;
    let best=root.join("decompiled_best");
    let best_files=if best.is_dir(){collect_all_files(&best,MAX_ENTRIES)?}else{Vec::new()};
    let use_best=best_files.iter().any(|p|p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false));
    let source=if use_best{best}else{root.join("decompiled")};
    let app=project.join("app");
    let java_root=app.join("src/main/java");
    let libs=app.join("libs");
    let assets=app.join("src/main/assets");
    for d in [&java_root,&libs,&assets]{fs::create_dir_all(d).map_err(|e|e.to_string())?;}
    let mut total=0u64;let mut copied=0usize;let mut java_count=0usize;let mut jar_count=0usize;let mut asset_count=0usize;let mut payload_count=0usize;
    if source.is_dir(){
        for p in collect_all_files(&source,MAX_ENTRIES)?{
            if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false){
                copy_recovery_file(&p,&source,&java_root,&mut total,&mut copied)?;java_count+=1;
            }
        }
    }
    let mut jar_names=std::collections::BTreeSet::new();
    for p in &all{
        if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("jar")).unwrap_or(false){
            let name=p.file_name().ok_or("JAR filename missing")?.to_string_lossy().to_string();
            if !jar_names.insert(name.clone()){continue;}
            let size=fs::metadata(p).map_err(|e|e.to_string())?.len();
            total=total.saturating_add(size);copied+=1;
            if copied>MAX_ENTRIES||total>MAX_TOTAL_UNCOMPRESSED{return Err("Recovered project exceeds file or size limits".to_owned());}
            fs::copy(p,libs.join(name)).map_err(|e|e.to_string())?;jar_count+=1;
        }
    }
    let asset_source=root.join("assets");
    if asset_source.is_dir(){for p in collect_all_files(&asset_source,MAX_ENTRIES)?{copy_recovery_file(&p,&asset_source,&assets,&mut total,&mut copied)?;asset_count+=1;}}
    let payload=project.join("recovered_payload");
    for name in ["res","lib","META-INF"]{
        let source_dir=root.join(name);if !source_dir.is_dir(){continue;}
        let dest=payload.join(name);fs::create_dir_all(&dest).map_err(|e|e.to_string())?;
        for p in collect_all_files(&source_dir,MAX_ENTRIES)?{copy_recovery_file(&p,&source_dir,&dest,&mut total,&mut copied)?;payload_count+=1;}
    }
    fs::write(project.join("settings.gradle"),"pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }\ndependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }\nrootProject.name = \"RecoveredProject\"\ninclude(\":app\")\n").map_err(|e|e.to_string())?;
    fs::write(project.join("build.gradle"),"plugins { id 'com.android.application' version '8.7.3' apply false }\n").map_err(|e|e.to_string())?;
    fs::write(app.join("build.gradle"),"plugins { id 'com.android.application' }\nandroid { namespace 'recovered.project'; compileSdk 35; defaultConfig { applicationId 'recovered.project'; minSdk 26; targetSdk 28; versionCode 1; versionName '1.0-recovered' }; compileOptions { sourceCompatibility JavaVersion.VERSION_17; targetCompatibility JavaVersion.VERSION_17 } }\ndependencies { implementation fileTree(dir: 'libs', include: ['*.jar']) }\n").map_err(|e|e.to_string())?;
    fs::write(app.join("src/main/AndroidManifest.xml"),"<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application android:label=\"Recovered project\" android:allowBackup=\"false\" android:supportsRtl=\"true\"></application></manifest>\n").map_err(|e|e.to_string())?;
    let readme=format!("# Recovered project\n\nJava source files copied: {java_count}\nJAR dependencies copied: {jar_count}\nAssets copied: {asset_count}\n\nThis is a reconstruction scaffold, not a guaranteed original project. Decompiled Java may be incomplete. Binary resources remain under recovered_payload and are not converted into editable Android resources. Original manifest, signing configuration, exact dependencies and launcher activity may not be recoverable.\n");
    fs::write(project.join("README_RECOVERY.md"),readme).map_err(|e|e.to_string())?;
    let workflow=project.join(".github/workflows/build-recovered.yml");
    fs::create_dir_all(workflow.parent().unwrap()).map_err(|e|e.to_string())?;
    fs::write(workflow,"name: Build recovered Android project\non:\n  workflow_dispatch:\n  push:\n    branches: [ main ]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-java@v5\n        with:\n          distribution: temurin\n          java-version: '17'\n      - uses: android-actions/setup-android@v4\n      - run: sdkmanager --install \"platforms;android-35\" \"build-tools;35.0.0\"\n      - uses: gradle/actions/setup-gradle@v4\n        with:\n          gradle-version: '8.9'\n      - run: gradle assembleDebug --stacktrace\n      - uses: actions/upload-artifact@v4\n        if: always()\n        with:\n          name: recovered-build-results\n          path: app/build/outputs/apk/**\n          if-no-files-found: warn\n").map_err(|e|e.to_string())?;
    let report=format!("GRADLE PROJECT GENERATED\n\nProject folder: recovered_project/\nJava source files copied: {java_count}\nJAR dependencies copied: {jar_count}\nAssets copied: {asset_count}\nPayload files copied: {payload_count}\n\nThe project is a reconstruction scaffold; build errors or missing dependencies may remain.\n");
    fs::write(root.join("recovery_report.txt"),&report).map_err(|e|e.to_string())?;
    Ok(serde_json::json!({"java_files":java_count,"jars":jar_count,"assets":asset_count,"payload_files":payload_count,"report":report}))
}



fn decompiler_quality_score(path:&Path)->Result<i64,String>{
    if fs::metadata(path).map_err(|e|e.to_string())?.len()>5*1024*1024{return Err("Java source exceeds 5 MiB scoring limit".to_owned());}
    let source=fs::read_to_string(path).map_err(|e|e.to_string())?;
    let non_empty=source.lines().filter(|l|!l.trim().is_empty()).count() as i64;
    let mut type_count=0i64;
    for token in source.split(|ch:char|!ch.is_ascii_alphanumeric()&&ch!='_'){
        if ["class","interface","enum","record"].contains(&token){type_count+=1;}
    }
    let lower=source.to_ascii_lowercase();
    let mut warnings=0i64;
    for term in ["decompilation failed","could not load","error decompiling","unsupported feature"]{
        warnings+=lower.match_indices(term).count() as i64;
    }
    Ok(non_empty+(source.len() as i64/80).min(2000)+type_count*25-warnings*250)
}

pub fn compare_decompiler_outputs(root:&Path)->Result<serde_json::Value,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut maps=Vec::<(&str,BTreeMap<String,PathBuf>)>::new();
    let mut aggregate_java_bytes=0u64;
    for (name,dir) in [("CFR","decompiled"),("Vineflower","decompiled_vineflower"),("Procyon","decompiled_procyon")]{
        let base=root.join(dir);let mut map=BTreeMap::new();
        if base.is_dir(){
            for p in collect_all_files(&base,20_000)?{
                if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false){
                    let size=fs::metadata(&p).map(|m|m.len()).unwrap_or(u64::MAX);
                    if size>5*1024*1024{continue;}
                    aggregate_java_bytes=aggregate_java_bytes.saturating_add(size);
                    if aggregate_java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
                    let rel=p.strip_prefix(&base).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
                    if is_safe_archive_path(&rel){map.insert(rel,p);}
                }
            }
        }
        maps.push((name,map));
    }
    let mut paths=std::collections::BTreeSet::new();
    for (_,map) in &maps{paths.extend(map.keys().cloned());}
    let best=root.join("decompiled_best");
    if best.exists(){fs::remove_dir_all(&best).map_err(|e|e.to_string())?;}
    fs::create_dir_all(&best).map_err(|e|e.to_string())?;
    let mut csv=String::from("java_path,cfr_score,vineflower_score,procyon_score,selected_engine\n");
    let mut best_count=0usize;let mut rows=0usize;let mut copied_bytes=0u64;
    for relative in paths{
        let mut scores:Vec<Option<i64>>=Vec::new();
        for (_,map) in &maps{
            scores.push(map.get(&relative).and_then(|p|decompiler_quality_score(p).ok()));
        }
        let mut winner:Option<(usize,i64)>=None;
        for (index,score) in scores.iter().enumerate(){
            if let Some(value)=score{if winner.map(|(_,best)|*value>best).unwrap_or(true){winner=Some((index,*value));}}
        }
        if let Some((index,_))=winner{
            let src=maps[index].1.get(&relative).unwrap();
            let dest=best.join(&relative);
            if let Some(parent)=dest.parent(){fs::create_dir_all(parent).map_err(|e|e.to_string())?;let canon=parent.canonicalize().map_err(|e|e.to_string())?;let base=best.canonicalize().map_err(|e|e.to_string())?;if !canon.starts_with(&base){return Err("Best Java path escapes output".to_owned());}}
            let size=fs::metadata(src).map_err(|e|e.to_string())?.len();copied_bytes=copied_bytes.saturating_add(size);
            if best_count>=20_000||copied_bytes>MAX_TOTAL_UNCOMPRESSED{return Err("Decompiler comparison exceeds output limits".to_owned());}
            fs::copy(src,&dest).map_err(|e|e.to_string())?;best_count+=1;
            let fields=vec![csv_quote(&relative),scores[0].map(|v|v.to_string()).unwrap_or_default(),scores[1].map(|v|v.to_string()).unwrap_or_default(),scores[2].map(|v|v.to_string()).unwrap_or_default(),maps[index].0.to_owned()];
            csv.push_str(&format!("{},{},{},{},{}\n",fields[0],csv_quote(&fields[1]),csv_quote(&fields[2]),csv_quote(&fields[3]),csv_quote(&fields[4])));
            rows+=1;
        }
    }
    fs::write(root.join("engine_comparison.csv"),csv).map_err(|e|e.to_string())?;
    let cfr_java=maps[0].1.len();
    Ok(serde_json::json!({"best_count":best_count,"comparison_rows":rows,"cfr_java_count":cfr_java}))
}

/// Lists files with an optional comma-separated set of extensions in one bounded traversal.
pub fn list_directory_files(root:&Path,extension:&str)->Result<Vec<String>,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut files=collect_all_files(&root,100_000)?;
    let extensions: Vec<String> = extension.split(',')
        .map(|value| value.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    if !extensions.is_empty(){
        files.retain(|p|p.extension().and_then(|v|v.to_str())
            .map(|value| extensions.iter().any(|ext| value.eq_ignore_ascii_case(ext)))
            .unwrap_or(false));
    }
    Ok(files.into_iter().map(|p|p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().replace('\\',"/")).collect())
}

pub fn search_directory_text(root:&Path, query:&str)->Result<Vec<String>,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if query.trim().is_empty(){return Err("Search query is empty".to_owned());}
    let q=query.to_lowercase(); let mut out=Vec::new();let mut total_read=0u64;
    for p in collect_all_files(&root,100_000)? {
        if out.len()>=200 { break; }
        let meta=match fs::metadata(&p){Ok(v)=>v,Err(_)=>continue};
        if meta.len()>2_000_000 {continue;}
        total_read=total_read.saturating_add(meta.len());
        if total_read>MAX_TOTAL_UNCOMPRESSED{break;}
        if let Ok(data)=fs::read(&p) {
            if String::from_utf8_lossy(&data).to_lowercase().contains(&q) {
                out.push(p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().into_owned());
            }
        }
    }
    Ok(out)
}


fn write_inventory_outputs(root: &Path, summary: &ModuleInventorySummary) -> Result<(), String> {
    let csv_path = root.join("module_inventory.csv");
    let mut csv_file = File::create(csv_path).map_err(|e| e.to_string())?;
    {
        let mut writer = csv::Writer::from_writer(&mut csv_file);
        writer.write_record(["category","name","premium","hidden","description","catalog_source","evidence_status","evidence_files"])
            .map_err(|e| e.to_string())?;
        for entry in &summary.entries {
            let paths = entry.path_matches.iter().chain(entry.text_matches.iter()).cloned().collect::<Vec<_>>().join("; ");
            writer.write_record([
                entry.item.category.as_str(), entry.item.name.as_str(),
                if entry.item.premium {"true"} else {"false"},
                if entry.item.hidden {"true"} else {"false"},
                entry.item.description.as_str(), entry.item.source.as_str(),
                entry.status.as_str(), paths.as_str()
            ]).map_err(|e| e.to_string())?;
        }
        writer.flush().map_err(|e| e.to_string())?;
    }

    let mut html = String::from("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Каталог модулей — BEBEBE X</title><style>body{font:15px system-ui;margin:20px;line-height:1.45}input{font:inherit;padding:9px;width:min(100%,520px)}table{border-collapse:collapse;width:100%;margin-top:16px}td,th{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid #9998}small{opacity:.7}</style></head><body><h1>Каталог модулей — статическая инвентаризация</h1>");
    html.push_str(&format!("<p>Записей: {} · совпадений в путях: {} · упоминаний в тексте: {} · без совпадений: {}</p><p>Совпадение имени не подтверждает наличие или работоспособность реализации.</p><input id=\"q\" type=\"search\" placeholder=\"Поиск по таблице\"><table><thead><tr><th>Категория</th><th>Модуль</th><th>Описание</th><th>Статус</th><th>Файлы</th><th>Источник</th></tr></thead><tbody>", summary.catalog_items, summary.matched_by_path, summary.matched_by_text_only, summary.no_evidence));
    for entry in &summary.entries {
        let paths = entry.path_matches.iter().chain(entry.text_matches.iter()).cloned().collect::<Vec<_>>().join("<br>");
        let flags = [if entry.item.premium {"premium"} else {""}, if entry.item.hidden {"hidden"} else {""}].into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
        html.push_str(&format!("<tr><td>{}</td><td><b>{}</b><br><small>{}</small></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&entry.item.category), html_escape(&entry.item.name), html_escape(&flags),
            html_escape(&entry.item.description), html_escape(&entry.status), html_escape(&paths), html_escape(&entry.item.source)));
    }
    html.push_str("</tbody></table><script>const q=document.getElementById('q');q.addEventListener('input',()=>{const v=q.value.toLowerCase();document.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.innerText.toLowerCase().includes(v));});</script></body></html>");
    fs::write(root.join("module_inventory.html"), html).map_err(|e| e.to_string())?;

    let mut report = String::from("ПОИСК КАТЕГОРИЙ МОДУЛЕЙ — RUST CORE\n\n");
    report.push_str(&format!("JSON просмотрено: {} · крупных пропущено: {} · ошибок: {}\nJava просмотрено: {} · крупных пропущено: {} · ошибок: {}\nУникальных записей каталога: {}\nPremium: {} · hidden: {}\nСовпадений в путях: {} · только текстовых упоминаний: {} · без совпадений: {}\n\n",
        summary.json_scanned, summary.json_oversized, summary.json_errors, summary.java_scanned,
        summary.java_oversized, summary.java_errors, summary.catalog_items, summary.premium_count,
        summary.hidden_count, summary.matched_by_path, summary.matched_by_text_only, summary.no_evidence));
    report.push_str("Сопоставление статическое и эвристическое. Оно не подтверждает наличие или работоспособность реализации; обфускация и динамическая регистрация могут скрывать связи.\n\n");
    report.push_str("\n=== ЭВРИСТИЧЕСКИЙ ПОИСК ПО JAVA ===\n");
    report.push_str(&format!("Java-файлов: {} · крупных пропущено: {} · ошибок чтения: {}\n", summary.java_scanned, summary.java_oversized, summary.java_errors));
    for (category, hits) in &summary.heuristic_categories {
        report.push_str(&format!("\n--- {} ({}) ---\n", category, hits.len()));
        if hits.is_empty() { report.push_str("Совпадений не найдено.\n"); }
        for hit in hits { report.push_str(&format!("{}\n", hit)); }
    }
    for entry in &summary.entries {
        report.push_str(&format!("• {} [{}] — {}\n  Категория: {}\n  Источник: {}\n",
            entry.item.name, [if entry.item.premium {"premium"} else {""}, if entry.item.hidden {"hidden"} else {""}].into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "),
            entry.status, entry.item.category, entry.item.source));
        if !entry.item.description.is_empty() { report.push_str(&format!("  {}\n", entry.item.description.chars().take(400).collect::<String>())); }
        for path in &entry.path_matches { report.push_str(&format!("  Путь: {}\n", path)); }
        for path in &entry.text_matches { report.push_str(&format!("  Упоминание: {}\n", path)); }
    }
    fs::write(root.join("module_categories_report.txt"), report).map_err(|e| e.to_string())?;
    Ok(())
}

/// Scans JSON module catalogs and decompiled Java sources with bounded file counts/sizes.
pub fn analyze_module_inventory(root: &Path) -> Result<ModuleInventorySummary, String> {
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut json_files = Vec::new();
    collect_files_limited(&root, "json", &mut json_files, 10_000)?;
    let mut catalog = Vec::new();
    let mut json_scanned = 0usize; let mut json_oversized = 0usize; let mut json_errors = 0usize;
    let mut json_bytes=0u64;
    for file in json_files {
        if catalog.len()>=5_000 { break; }
        let size = file.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
        if size > 5 * 1024 * 1024 { json_oversized += 1; continue; }
        json_bytes=json_bytes.saturating_add(size);
        if json_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let source = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        match fs::read_to_string(&file).ok().and_then(|s| parse_module_catalog(&s, &source).ok()) {
            Some(items) => { json_scanned += 1; catalog.extend(items.into_iter().take(5_000usize.saturating_sub(catalog.len()))); }
            None => json_errors += 1,
        }
    }
    catalog.sort_by(|a,b| a.category.to_lowercase().cmp(&b.category.to_lowercase()).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    catalog.dedup_by(|a,b| a.category.eq_ignore_ascii_case(&b.category) && a.name.eq_ignore_ascii_case(&b.name));
    let mut java_files = Vec::new();
    for dir in ["decompiled","decompiled_vineflower","decompiled_procyon"] {
        let path = root.join(dir);
        if path.is_dir() { collect_files_limited(&path, "java", &mut java_files, 20_000)?; }
    }
    let mut evidence: Vec<ModuleEvidence> = catalog.into_iter().map(|item| ModuleEvidence { item, status:"no_static_match".to_owned(), path_matches:Vec::new(), text_matches:Vec::new() }).collect();
    let category_rules: [(&str, &[&str]); 8] = [
        ("Combat", &["combat","killaura","aimassist","autoclick","triggerbot","velocity","reach","critical","autototem","antiknockback"]),
        ("Misc", &["misc","middleclick","spammer","macro","autoreconnect","chat","friend","waypoint"]),
        ("Movement", &["movement","speed","flight","fly","sprint","step","jesus","strafe","noslow","longjump"]),
        ("Player", &["player","inventory","scaffold","autoeat","fastplace","nofall","blink"]),
        ("Render", &["render","esp","hud","nametag","tracers","chams","shader","overlay","fullbright"]),
        ("World", &["world","timer","weather","xray","block","chunk","nuker","scanhud"]),
        ("Exploit", &["exploit","packet","crash","desync","bypass","disabler"]),
        ("Utility", &["utility","config","module","command","setting","toggle"]),
    ];
    let mut heuristic_categories: BTreeMap<String, Vec<String>> = category_rules.iter()
        .map(|(name, _)| ((*name).to_owned(), Vec::new())).collect();
    let mut path_patterns=Vec::new();let mut path_indexes=Vec::new();
    let mut text_patterns=Vec::new();let mut text_indexes=Vec::new();
    for (index,entry) in evidence.iter().enumerate(){
        let compact:String=entry.item.name.to_lowercase().chars().filter(|c|c.is_ascii_alphanumeric()).collect();
        if compact.len()>=5{path_patterns.push(compact);path_indexes.push(index);}
        let name=entry.item.name.to_lowercase();
        if name.len()>=4{text_patterns.push(name);text_indexes.push(index);}
    }
    let path_matcher=if path_patterns.is_empty(){None}else{Some(AhoCorasick::new(&path_patterns).map_err(|e|e.to_string())?)};
    let text_matcher=if text_patterns.is_empty(){None}else{Some(AhoCorasick::new(&text_patterns).map_err(|e|e.to_string())?)};
    let mut java_scanned=0usize; let mut java_oversized=0usize; let mut java_errors=0usize;
    let mut java_bytes=0u64;
    for file in java_files {
        let size=file.metadata().map(|m|m.len()).unwrap_or(u64::MAX);
        if size>2*1024*1024 { java_oversized+=1; continue; }
        java_bytes=java_bytes.saturating_add(size);
        if java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let text=match fs::read_to_string(&file) { Ok(v)=>v.to_lowercase(), Err(_)=>{java_errors+=1;continue;} };
        java_scanned+=1;
        let relative=file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let path_lower=relative.to_lowercase();
        let compact_path:String=path_lower.chars().filter(|c|c.is_ascii_alphanumeric()).collect();
        for (category, words) in &category_rules {
            let matched: Vec<&str> = words.iter().copied().filter(|word| {
                path_lower.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|part| part == *word)
                    || text.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|part| part == *word)
            }).take(4).collect();
            if !matched.is_empty() {
                let bucket = heuristic_categories.get_mut(*category).expect("category initialized");
                let line = format!("{}  [{}]", relative, matched.join(", "));
                if bucket.len() < 250 && !bucket.contains(&line) { bucket.push(line); }
            }
        }
        let mut path_hit=vec![false;evidence.len()];
        if let Some(matcher)=&path_matcher{
            for found in matcher.find_overlapping_iter(&compact_path){
                let index=path_indexes[found.pattern().as_usize()];
                path_hit[index]=true;
                let matches=&mut evidence[index].path_matches;
                if matches.len()<5&&!matches.contains(&relative){matches.push(relative.clone());}
            }
        }
        if let Some(matcher)=&text_matcher{
            for found in matcher.find_overlapping_iter(&text){
                let index=text_indexes[found.pattern().as_usize()];
                if path_hit[index]{continue;}
                let matches=&mut evidence[index].text_matches;
                if matches.len()<5&&!matches.contains(&relative){matches.push(relative.clone());}
            }
        }
    }
    let matched_by_path=evidence.iter().filter(|e|!e.path_matches.is_empty()).count();
    let matched_by_text_only=evidence.iter().filter(|e|e.path_matches.is_empty()&&!e.text_matches.is_empty()).count();
    let no_evidence=evidence.len().saturating_sub(matched_by_path+matched_by_text_only);
    for entry in &mut evidence {
        entry.status=(if !entry.path_matches.is_empty() {"path_name_match"} else if !entry.text_matches.is_empty() {"java_text_mention"} else {"no_static_match"}).to_owned();
    }
    let summary=ModuleInventorySummary {
        json_scanned,json_oversized,json_errors,java_scanned,java_oversized,java_errors,
        catalog_items:evidence.len(),matched_by_path,matched_by_text_only,no_evidence,heuristic_categories,
        premium_count:evidence.iter().filter(|e|e.item.premium).count(),
        hidden_count:evidence.iter().filter(|e|e.item.hidden).count(),entries:evidence
    };
    write_inventory_outputs(&root,&summary)?;
    Ok(summary)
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

pub fn extract_archive_all<R: Read + Seek>(reader: R, output_dir: &Path) -> Result<usize,String> {
    let mut archive=zip::ZipArchive::new(reader).map_err(|e|format!("ZIP open failed: {e}"))?;
    if archive.len()>MAX_ENTRIES{return Err(format!("Archive has {} entries; limit is {}",archive.len(),MAX_ENTRIES));}
    fs::create_dir_all(output_dir).map_err(|e|e.to_string())?;
    let root=output_dir.canonicalize().map_err(|e|e.to_string())?;
    let mut count=0usize; let mut total=0u64; let mut buf=[0u8;32768];
    for index in 0..archive.len(){
        let mut entry=archive.by_index(index).map_err(|e|format!("ZIP entry {index}: {e}"))?;
        let name=entry.name().to_owned();
        if !is_safe_archive_path(&name){continue;}
        if entry.unix_mode().map(|m|(m&0o170000)==0o120000).unwrap_or(false){continue;}
        let destination=root.join(Path::new(&name));
        if !destination.starts_with(&root){return Err(format!("Unsafe archive path: {name}"));}
        if entry.is_dir(){
            fs::create_dir_all(&destination).map_err(|e|format!("Create directory {name}: {e}"))?;
            let canonical=destination.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){return Err(format!("Directory escapes output: {name}"));}
            continue;
        }
        if let Some(parent)=destination.parent(){
            fs::create_dir_all(parent).map_err(|e|format!("Create parent for {name}: {e}"))?;
            let canonical=parent.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){return Err(format!("Parent escapes output: {name}"));}
        }
        let mut output=OpenOptions::new().write(true).create_new(true).open(&destination)
            .map_err(|e|format!("Create extracted file {name}: {e}"))?;
        loop{
            let n=entry.read(&mut buf).map_err(|e|format!("Read {name}: {e}"))?;
            if n==0{break;}
            total=total.saturating_add(n as u64);
            if total>MAX_TOTAL_UNCOMPRESSED{return Err("Archive extraction exceeds 512 MiB limit".to_owned());}
            output.write_all(&buf[..n]).map_err(|e|format!("Write {name}: {e}"))?;
        }
        count+=1;
    }
    Ok(count)
}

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
        // Refuse existing files/symlinks and duplicate ZIP entries.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
            .map_err(|e| format!("Create new file {name}: {e}"))?;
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
fn add_resource_directory_to_zip(
    root: &Path,
    current: &Path,
    writer: &mut zip::ZipWriter<File>,
    count: &mut usize,
    total: &mut u64,
) -> Result<(), String> {
    let entries = fs::read_dir(current).map_err(|e| format!("Read resource directory failed: {e}"))?;
    for item in entries {
        let item = item.map_err(|e| e.to_string())?;
        let file_type = item.file_type().map_err(|e| e.to_string())?;
        if file_type.is_symlink() { continue; }
        let path = item.path();
        if file_type.is_dir() {
            add_resource_directory_to_zip(root, &path, writer, count, total)?;
            continue;
        }
        if !file_type.is_file() { continue; }
        let canonical = path.canonicalize().map_err(|e| e.to_string())?;
        if !canonical.starts_with(root) { return Err("Resource path escapes export directory".to_owned()); }
        let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
        let name = relative.to_string_lossy().replace('\\', "/");
        if !is_safe_archive_path(&name) || !is_allowed_resource(&name) { continue; }
        *count += 1;
        if *count > MAX_ENTRIES { return Err("Resource export exceeds 20,000 files".to_owned()); }
        let mut input = File::open(&canonical).map_err(|e| e.to_string())?;
        let mut options = zip::write::SimpleFileOptions::default();
        options = options.compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(name.clone(), options).map_err(|e| format!("ZIP entry {name}: {e}"))?;
        let mut buffer = [0u8; 32 * 1024];
        loop {
            let n = input.read(&mut buffer).map_err(|e| format!("Read {name}: {e}"))?;
            if n == 0 { break; }
            *total = total.saturating_add(n as u64);
            if *total > MAX_TOTAL_UNCOMPRESSED { return Err("Resource export exceeds 512 MiB".to_owned()); }
            writer.write_all(&buffer[..n]).map_err(|e| format!("Write ZIP {name}: {e}"))?;
        }
    }
    Ok(())
}

/// Creates a ZIP containing only allowlisted, non-executable resource files.
pub fn create_resource_zip(source_dir: &Path, output_file: &Path) -> Result<(usize, u64), String> {
    let root = source_dir.canonicalize().map_err(|e| format!("Source directory error: {e}"))?;
    if !root.is_dir() { return Err("Resource source is not a directory".to_owned()); }
    let output_parent = output_file.parent().unwrap_or_else(|| Path::new("."));
    let canonical_output_parent = output_parent.canonicalize()
        .map_err(|e| format!("ZIP output directory error: {e}"))?;
    if canonical_output_parent.starts_with(&root) {
        return Err("ZIP output must be outside the resource source directory".to_owned());
    }
    if output_file.exists() { fs::remove_file(output_file).map_err(|e| e.to_string())?; }
    let file = File::create(output_file).map_err(|e| format!("Create ZIP failed: {e}"))?;
    let mut writer = zip::ZipWriter::new(file);
    let mut count = 0usize;
    let mut total = 0u64;
    if let Err(error) = add_resource_directory_to_zip(&root, &root, &mut writer, &mut count, &mut total) {
        drop(writer);
        let _ = fs::remove_file(output_file);
        return Err(error);
    }
    writer.finish().map_err(|e| format!("Finish ZIP failed: {e}"))?;
    Ok((count, total))
}


pub fn create_directory_zip(source_dir: &Path, output_file: &Path) -> Result<(usize,u64),String> {
    let root=source_dir.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Export source is not a directory".to_owned());}
    let parent=output_file.parent().unwrap_or_else(||Path::new(".")).canonicalize().map_err(|e|e.to_string())?;
    if parent.starts_with(&root){return Err("ZIP output must be outside source directory".to_owned());}
    let file=OpenOptions::new().write(true).create_new(true).open(output_file).map_err(|e|format!("Create ZIP output failed: {e}"))?;
    let mut writer=zip::ZipWriter::new(file);
    let mut count=0usize; let mut total=0u64;
    let result=(||->Result<(),String>{
        for path in collect_all_files(&root,MAX_ENTRIES+1)? {
            let canonical=path.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root) {continue;}
            let name=canonical.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&name){continue;}
            count+=1;
            if count>MAX_ENTRIES{return Err("Export exceeds 20,000 files".to_owned());}
            let mut input=File::open(&canonical).map_err(|e|e.to_string())?;
            writer.start_file(name.clone(),zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).map_err(|e|format!("ZIP entry {name}: {e}"))?;
            let mut buf=[0u8;32768];
            loop{let n=input.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break;}total=total.saturating_add(n as u64);if total>MAX_TOTAL_UNCOMPRESSED{return Err("Export exceeds 512 MiB".to_owned());}writer.write_all(&buf[..n]).map_err(|e|e.to_string())?;}
        }
        Ok(())
    })();
    if let Err(e)=result{drop(writer);let _=fs::remove_file(output_file);return Err(e);}
    writer.finish().map_err(|e|e.to_string())?;
    Ok((count,total))
}




fn safe_java_identifier(value:&str)->String{
    let cleaned:String=value.chars().map(|ch|if ch.is_ascii_alphanumeric()||ch=='_'||ch=='$'{ch}else{'_'}).collect();
    if cleaned.is_empty(){"Unknown".to_owned()}else if cleaned.chars().next().map(|v|v.is_ascii_digit()).unwrap_or(false){format!("_{cleaned}")}else{cleaned}
}

pub fn write_decompiler_java(root:&Path,engine:&str,class_name:&str,source:&str)->Result<String,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Decompiler output root is not a directory".to_owned());}
    let engine_dir=match engine{"cfr"=>"decompiled","procyon"=>"decompiled_procyon",_=>return Err("Unsupported decompiler output engine".to_owned())};
    let base=root.join(engine_dir);fs::create_dir_all(&base).map_err(|e|e.to_string())?;
    let package=source.lines().find_map(|line|{
        let trimmed=line.trim();
        trimmed.strip_prefix("package ").and_then(|v|v.strip_suffix(';')).map(str::trim).filter(|v|!v.is_empty())
    });
    let normalized=class_name.replace('\\',"/");
    let leaf=normalized.rsplit('/').next().unwrap_or(&normalized);
    let leaf=leaf.strip_suffix(".class").or_else(||leaf.strip_suffix(".java")).unwrap_or(leaf);
    let simple=safe_java_identifier(leaf.rsplit('.').next().unwrap_or(leaf));
    let fallback=Path::new(&normalized).parent()
        .map(|p|p.to_string_lossy().replace('\\',"/").replace('/',"."))
        .filter(|v|!v.is_empty())
        .or_else(||normalized.rsplit_once('.').map(|(prefix,_)|prefix.to_owned()))
        .unwrap_or_default();
    let package_name=package.map(str::to_owned).unwrap_or(fallback);
    let mut relative=PathBuf::new();
    if !package_name.is_empty(){for part in package_name.split('.').filter(|v|!v.is_empty()){relative.push(safe_java_identifier(part));}}
    relative.push(format!("{simple}.java"));
    if !is_safe_archive_path(&relative.to_string_lossy().replace('\\',"/")){return Err("Unsafe Java output path".to_owned());}
    let output=base.join(&relative);
    let parent=output.parent().ok_or("Missing Java output parent")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
    let canonical_base=base.canonicalize().map_err(|e|e.to_string())?;
    if !canonical_parent.starts_with(&canonical_base){return Err("Java output escapes decompiler directory".to_owned());}
    if fs::symlink_metadata(&output).map(|m|m.file_type().is_symlink()).unwrap_or(false){return Err("Refusing to overwrite symlink Java output".to_owned());}
    fs::write(&output,source).map_err(|e|e.to_string())?;
    Ok(relative.to_string_lossy().replace('\\',"/"))
}


pub fn copy_decompiler_fallback(root:&Path,relative:&str)->Result<String,String>{
    if !is_safe_archive_path(relative){return Err("Unsafe fallback Java path".to_owned());}
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut source=None;
    for dir in ["decompiled_vineflower","decompiled"]{
        let candidate=root.join(dir).join(relative);
        if candidate.is_file(){
            let canonical=candidate.canonicalize().map_err(|e|e.to_string())?;
            if canonical.starts_with(&root.join(dir).canonicalize().map_err(|e|e.to_string())?){
                source=Some(canonical);break;
            }
        }
    }
    let source=source.ok_or("No fallback Java source found")?;
    let base=root.join("decompiled_procyon");fs::create_dir_all(&base).map_err(|e|e.to_string())?;
    let output=base.join(relative);
    let parent=output.parent().ok_or("Missing fallback output parent")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
    if !canonical_parent.starts_with(base.canonicalize().map_err(|e|e.to_string())?){return Err("Fallback output escapes Procyon directory".to_owned());}
    if fs::symlink_metadata(&output).map(|m|m.file_type().is_symlink()).unwrap_or(false){return Err("Refusing to overwrite fallback symlink".to_owned());}
    fs::copy(source,&output).map_err(|e|e.to_string())?;
    Ok(relative.to_owned())
}

pub fn create_class_index_jar(source_dir:&Path,output_file:&Path)->Result<(usize,u64),String>{
    let root=source_dir.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("CLASS index source is not a directory".to_owned());}
    let parent=output_file.parent().unwrap_or_else(||Path::new(".")).canonicalize().map_err(|e|e.to_string())?;
    if parent.starts_with(&root){return Err("CLASS index output must be outside source directory".to_owned());}
    let file=OpenOptions::new().write(true).create_new(true).open(output_file).map_err(|e|format!("Create CLASS index failed: {e}"))?;
    let mut writer=zip::ZipWriter::new(file);
    let mut count=0usize;let mut total=0u64;
    let mut class_files=Vec::new();
    collect_files_limited(&root,"class",&mut class_files,MAX_ENTRIES+1)?;
    let result=(||->Result<(),String>{
        for path in class_files{
            let canonical=path.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){continue;}
            let name=canonical.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&name){continue;}
            count+=1;if count>MAX_ENTRIES{return Err("CLASS index exceeds 20,000 entries".to_owned());}
            let mut input=File::open(&canonical).map_err(|e|e.to_string())?;
            writer.start_file(name.clone(),zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).map_err(|e|format!("CLASS index entry {name}: {e}"))?;
            let mut buffer=[0u8;32768];
            loop{let n=input.read(&mut buffer).map_err(|e|e.to_string())?;if n==0{break;}total=total.saturating_add(n as u64);if total>MAX_TOTAL_UNCOMPRESSED{return Err("CLASS index exceeds 512 MiB".to_owned());}writer.write_all(&buffer[..n]).map_err(|e|e.to_string())?;}
        }
        Ok(())
    })();
    if let Err(e)=result{drop(writer);let _=fs::remove_file(output_file);return Err(e);}
    writer.finish().map_err(|e|e.to_string())?;
    Ok((count,total))
}

pub fn read_class_bytes_bounded(path:&Path)->Result<Vec<u8>,String>{
    let mut file=File::open(path).map_err(|e|e.to_string())?;
    let size=file.metadata().map_err(|e|e.to_string())?.len();
    const LIMIT:u64=16*1024*1024;
    if size==0||size>LIMIT{return Err("CLASS file is empty or exceeds 16 MiB Procyon read limit".to_owned());}
    let mut bytes=Vec::with_capacity(size as usize);
    file.take(LIMIT+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len() as u64>LIMIT{return Err("CLASS file grew beyond 16 MiB read limit".to_owned());}
    if bytes.get(0..4)!=Some(&[0xCA,0xFE,0xBA,0xBE]){return Err("Invalid JVM CLASS magic".to_owned());}
    Ok(bytes)
}

pub fn minimal_sentinel_class_bytes()->Vec<u8>{
    let mut out=vec![0xCA,0xFE,0xBA,0xBE,0,0,0,52,0,5];
    let name="bebebe/internal/MissingClassSentinel";
    out.push(1);out.extend_from_slice(&(name.len() as u16).to_be_bytes());out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[7,0,1]);
    let object="java/lang/Object";
    out.push(1);out.extend_from_slice(&(object.len() as u16).to_be_bytes());out.extend_from_slice(object.as_bytes());
    out.extend_from_slice(&[7,0,3,0,1,0,2,0,4,0,0,0,0,0,0,0,0]);
    out
}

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
                let decoded = decode_modified_utf8(data);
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


#[derive(Debug, Clone, Serialize)]
pub struct ClassMethodReference {
    pub owner: String,
    pub name: String,
    pub descriptor: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassFieldInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub attributes: Vec<String>,
    pub constant_value_index: Option<u16>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JvmControlFlowSummary {
    pub instruction_count: usize,
    pub basic_block_count: usize,
    pub branch_count: usize,
    pub conditional_branch_count: usize,
    pub switch_count: usize,
    pub invalid_branch_targets: usize,
    pub exception_handler_count: usize,
    pub valid_exception_handlers: usize,
    pub invalid_exception_ranges: usize,
    pub exception_edge_count: usize,
    pub max_stack_height: usize,
    pub stack_underflow_count: usize,
    pub stack_analysis_complete: bool,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassMethodInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub attributes: Vec<String>,
    pub code_attribute_bytes: Option<u32>,
    pub signature: Option<String>,
    pub declared_exceptions: Vec<String>,
    pub invocations: Vec<ClassMethodReference>,
    pub control_flow: Option<JvmControlFlowSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassStructureReport {
    pub class_name: String,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub method_references: Vec<ClassMethodReference>,
    pub fields: Vec<ClassFieldInfo>,
    pub methods: Vec<ClassMethodInfo>,
    pub fields_count: u16,
    pub methods_count: u16,
    pub class_attributes: Vec<String>,
    pub major_version: u16,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
enum CpItem {
    Empty,
    Utf8(String),
    Class(u16),
    NameAndType(u16, u16),
    Ref(u8, u16, u16),
    InvokeDynamic(u16),
    Other,
}


fn decode_modified_utf8(bytes:&[u8])->String{
    let mut units=Vec::<u16>::with_capacity(bytes.len());
    let mut i=0usize;
    while i<bytes.len(){
        let b=bytes[i];
        if b&0x80==0{units.push(b as u16);i+=1;}
        else if b&0xE0==0xC0 && i+1<bytes.len() && bytes[i+1]&0xC0==0x80{
            units.push((((b&0x1F) as u16)<<6)|((bytes[i+1]&0x3F) as u16));i+=2;
        }else if b&0xF0==0xE0 && i+2<bytes.len() && bytes[i+1]&0xC0==0x80 && bytes[i+2]&0xC0==0x80{
            units.push((((b&0x0F) as u16)<<12)|(((bytes[i+1]&0x3F) as u16)<<6)|((bytes[i+2]&0x3F) as u16));i+=3;
        }else{units.push(0xFFFD);i+=1;}
    }
    String::from_utf16_lossy(&units)
}

fn class_u16(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    let v = bytes.get(*pos..pos.checked_add(2).ok_or("CLASS offset overflow")?)
        .ok_or("Truncated CLASS structure")?;
    *pos += 2;
    Ok(u16::from_be_bytes([v[0], v[1]]))
}

fn cp_utf8(pool: &[CpItem], index: u16) -> Result<String, String> {
    match pool.get(index as usize) {
        Some(CpItem::Utf8(v)) => Ok(v.clone()),
        _ => Err(format!("Invalid CONSTANT_Utf8 index {index}")),
    }
}


fn resolve_invocation(pool:&[CpItem],index:u16)->Option<ClassMethodReference>{
    match pool.get(index as usize)? {
        CpItem::Ref(tag,owner_index,nat_index) if *tag==10||*tag==11=>{
            let owner=cp_class_name(pool,*owner_index).ok()?;
            if let CpItem::NameAndType(name,desc)=pool.get(*nat_index as usize)?{
                Some(ClassMethodReference{owner,name:cp_utf8(pool,*name).ok()?,descriptor:cp_utf8(pool,*desc).ok()?,kind:if *tag==11{"interface_method"}else{"method"}.to_owned()})
            }else{None}
        }
        CpItem::InvokeDynamic(nat_index)=>{
            if let CpItem::NameAndType(name,desc)=pool.get(*nat_index as usize)?{
                Some(ClassMethodReference{owner:"<invokedynamic>".to_owned(),name:cp_utf8(pool,*name).ok()?,descriptor:cp_utf8(pool,*desc).ok()?,kind:"invokedynamic".to_owned()})
            }else{None}
        }
        _=>None
    }
}

fn method_descriptor_stack_effect(descriptor: &str, has_receiver: bool) -> Option<(usize, usize)> {
    fn field_slots(bytes: &[u8], at: &mut usize) -> Option<usize> {
        let first = *bytes.get(*at)?;
        *at += 1;
        match first {
            b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => Some(1),
            b'J' | b'D' => Some(2),
            b'L' => {
                let start = *at;
                while *bytes.get(*at)? != b';' { *at += 1; }
                if *at == start { return None; }
                *at += 1;
                Some(1)
            }
            b'[' => {
                while bytes.get(*at) == Some(&b'[') { *at += 1; }
                let slots = field_slots(bytes, at)?;
                if slots == 0 { None } else { Some(1) }
            }
            _ => None,
        }
    }
    let bytes = descriptor.as_bytes();
    if bytes.first() != Some(&b'(') { return None; }
    let mut at = 1usize;
    let mut pop = usize::from(has_receiver);
    while bytes.get(at) != Some(&b')') {
        pop = pop.checked_add(field_slots(bytes, &mut at)?)?;
    }
    at += 1;
    let push = if bytes.get(at) == Some(&b'V') {
        at += 1;
        0
    } else {
        field_slots(bytes, &mut at)?
    };
    if at != bytes.len() { return None; }
    Some((pop, push))
}

fn field_descriptor_slots(descriptor: &str) -> Option<usize> {
    let bytes = descriptor.as_bytes();
    let mut at = 0usize;
    let slots = match *bytes.get(at)? {
        b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => { at += 1; 1 }
        b'J' | b'D' => { at += 1; 2 }
        b'L' => {
            at += 1;
            let start = at;
            while *bytes.get(at)? != b';' { at += 1; }
            if at == start { return None; }
            at += 1;
            1
        }
        b'[' => {
            while bytes.get(at) == Some(&b'[') { at += 1; }
            match *bytes.get(at)? {
                b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => at += 1,
                b'L' => {
                    at += 1;
                    let start = at;
                    while *bytes.get(at)? != b';' { at += 1; }
                    if at == start { return None; }
                    at += 1;
                }
                _ => return None,
            }
            1
        }
        _ => return None,
    };
    if at == bytes.len() { Some(slots) } else { None }
}

fn field_instruction_stack_effect(op: u8, code: &[u8], pc: usize, pool: &[CpItem]) -> Option<(usize, usize, usize)> {
    if !(0xb2..=0xb5).contains(&op) { return None; }
    let operands = code.get(pc..pc.checked_add(3)?)?;
    let index = u16::from_be_bytes([operands[1], operands[2]]);
    let CpItem::Ref(9, _, nat_index) = pool.get(index as usize)? else { return None; };
    let CpItem::NameAndType(_, descriptor_index) = pool.get(*nat_index as usize)? else { return None; };
    let descriptor = cp_utf8(pool, *descriptor_index).ok()?;
    let slots = field_descriptor_slots(&descriptor)?;
    let (pop, push) = match op {
        0xb2 => (0, slots),
        0xb3 => (slots, 0),
        0xb4 => (1, slots),
        0xb5 => (slots.checked_add(1)?, 0),
        _ => return None,
    };
    Some((3, pop, push))
}

fn invocation_instruction_stack_effect(
    op: u8, code: &[u8], pc: usize, pool: &[CpItem]
) -> Option<(usize, usize, usize)> {
    let len = match op { 0xb9 | 0xba => 5, 0xb6..=0xb8 => 3, _ => return None };
    let operands = code.get(pc..pc.checked_add(len)?)?;
    let index = u16::from_be_bytes([operands[1], operands[2]]);
    let entry = pool.get(index as usize)?;
    let valid_kind = match (op, entry) {
        (0xb6, CpItem::Ref(10, _, _)) => true,
        (0xb7 | 0xb8, CpItem::Ref(tag, _, _)) => *tag == 10 || *tag == 11,
        (0xb9, CpItem::Ref(11, _, _)) => true,
        (0xba, CpItem::InvokeDynamic(_)) => true,
        _ => false,
    };
    if !valid_kind { return None; }
    let reference = resolve_invocation(pool, index)?;
    let has_receiver = matches!(op, 0xb6 | 0xb7 | 0xb9);
    let (pop, push) = method_descriptor_stack_effect(&reference.descriptor, has_receiver)?;
    if op == 0xb9 {
        if operands[3] as usize != pop || operands[3] == 0 || operands[4] != 0 { return None; }
    }
    if op == 0xba && (operands[3] != 0 || operands[4] != 0) { return None; }
    Some((len, pop, push))
}

/// Bounded structural CFG pass: identifies instruction boundaries and basic-block leaders.
/// It models structural exception-handler edges but does not evaluate stack types or semantic reachability.
pub fn analyze_jvm_control_flow(code: &[u8]) -> JvmControlFlowSummary {
    analyze_jvm_control_flow_with_exceptions(code, &[])
}

fn analyze_jvm_control_flow_with_exceptions(code: &[u8], exception_ranges: &[(usize, usize, usize)]) -> JvmControlFlowSummary {
    analyze_jvm_control_flow_with_pool(code, exception_ranges, None)
}

fn analyze_jvm_control_flow_with_pool(code: &[u8], exception_ranges: &[(usize, usize, usize)], pool: Option<&[CpItem]>) -> JvmControlFlowSummary {
    use std::collections::BTreeSet;
    let mut leaders = BTreeSet::new();
    let mut instruction_boundaries = BTreeSet::new();
    if !code.is_empty() { leaders.insert(0usize); }
    instruction_boundaries.insert(code.len());
    let mut pc = 0usize;
    let mut instruction_count = 0usize;
    let mut branch_count = 0usize;
    let mut conditional_branch_count = 0usize;
    let mut switch_count = 0usize;
    let mut invalid_branch_targets = 0usize;
    let mut pending_branch_targets = Vec::<usize>::new();
    let mut complete = true;
    while pc < code.len() {
        instruction_boundaries.insert(pc);
        let op = code[pc];
        let mut len = match op {
            0x10|0x12|0x15..=0x19|0x36..=0x3a|0xa9|0xbc => 2,
            0x11|0x13|0x14|0x84|0x99..=0xa8|0xb2..=0xb8|0xbb|0xbd|0xc0|0xc1|0xc6|0xc7 => 3,
            0xb9|0xba|0xc8|0xc9 => 5,
            0xc5 => 4,
            0xc4 => {
                if pc+1>=code.len(){complete=false;break;}
                if code[pc+1]==0x84 {6} else {4}
            }
            0xaa => {
                let pad=(4-((pc+1)%4))%4; let base=pc+1+pad;
                if base+12>code.len(){complete=false;break;}
                let low=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap()) as i64;
                let high=i32::from_be_bytes(code[base+8..base+12].try_into().unwrap()) as i64;
                let n=high-low+1;
                if n<0 || n>65536 {complete=false;break;}
                switch_count+=1; branch_count+=1;
                let default=i32::from_be_bytes(code[base..base+4].try_into().unwrap()) as i64;
                let mut offsets=vec![default];
                let table=base+12;
                for k in 0..n as usize {
                    let at=table+k*4;
                    if at+4>code.len(){complete=false;break;}
                    offsets.push(i32::from_be_bytes(code[at..at+4].try_into().unwrap()) as i64);
                }
                if !complete {break;}
                for off in offsets {
                    let target=pc as i64+off;
                    if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
                    else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
                }
                if pc+1+pad+12+(n as usize)*4 < code.len(){leaders.insert(pc+1+pad+12+(n as usize)*4);}
                1+pad+12+(n as usize)*4
            }
            0xab => {
                let pad=(4-((pc+1)%4))%4; let base=pc+1+pad;
                if base+8>code.len(){complete=false;break;}
                let pairs=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                if pairs<0 || pairs>65536 {complete=false;break;}
                switch_count+=1; branch_count+=1;
                let default=i32::from_be_bytes(code[base..base+4].try_into().unwrap()) as i64;
                let mut offsets=vec![default];
                for k in 0..pairs as usize {
                    let at=base+8+k*8+4;
                    if at+4>code.len(){complete=false;break;}
                    offsets.push(i32::from_be_bytes(code[at..at+4].try_into().unwrap()) as i64);
                }
                if !complete {break;}
                for off in offsets {
                    let target=pc as i64+off;
                    if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
                    else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
                }
                let total=1+pad+8+(pairs as usize)*8;
                if pc+total<code.len(){leaders.insert(pc+total);}
                total
            }
            _ => 1,
        };
        if len==0 || pc.saturating_add(len)>code.len(){complete=false;break;}
        let is_short_branch=(0x99..=0xa8).contains(&op)||op==0xc6||op==0xc7;
        let is_wide_branch=op==0xc8||op==0xc9;
        if is_short_branch || is_wide_branch {
            branch_count+=1;
            let is_conditional=(0x99..=0xa6).contains(&op)||op==0xc6||op==0xc7;
            if is_conditional {conditional_branch_count+=1;}
            let offset=if is_wide_branch {
                i32::from_be_bytes(code[pc+1..pc+5].try_into().unwrap()) as i64
            } else {
                i16::from_be_bytes([code[pc+1],code[pc+2]]) as i64
            };
            let target=pc as i64+offset;
            if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
            else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
            // The instruction after any branch starts a new block, even when
            // an unconditional transfer makes that block unreachable.
            if pc+len<code.len(){leaders.insert(pc+len);}
        } else if matches!(op,0xac..=0xb1|0xbf) {
            if pc+len<code.len(){leaders.insert(pc+len);}
        }
        pc+=len;
        instruction_count+=1;
    }
    if pc!=code.len(){complete=false;}
    for target in pending_branch_targets {
        if !instruction_boundaries.contains(&target) { invalid_branch_targets += 1; }
    }
    let mut valid_exception_handlers=0usize;
    let mut invalid_exception_ranges=0usize;
    let mut exception_edge_count=0usize;
    for &(start, end, handler) in exception_ranges {
        let valid = start < end && end <= code.len()
            && instruction_boundaries.contains(&start)
            && instruction_boundaries.contains(&end)
            && instruction_boundaries.contains(&handler)
            && handler < code.len();
        if !valid {
            invalid_exception_ranges += 1;
            continue;
        }
        valid_exception_handlers += 1;
        leaders.insert(start);
        if end < code.len() { leaders.insert(end); }
        leaders.insert(handler);
        exception_edge_count += leaders.range(start..end).count();
    }
    let (max_stack_height, stack_underflow_count, stack_analysis_complete) =
        analyze_linear_jvm_stack_height(code, exception_ranges, pool);
    JvmControlFlowSummary{instruction_count,basic_block_count:leaders.len(),branch_count,
        conditional_branch_count,switch_count,invalid_branch_targets,
        exception_handler_count:exception_ranges.len(),valid_exception_handlers,
        invalid_exception_ranges,exception_edge_count,max_stack_height,stack_underflow_count,
        stack_analysis_complete,complete}
}

/// Conservative first-pass stack-height check. It deliberately stops at control-flow,
/// calls, category-2 values and unsupported instructions; it is not a JVM verifier.
fn analyze_linear_jvm_stack_height(code: &[u8], exception_ranges: &[(usize, usize, usize)], pool: Option<&[CpItem]>) -> (usize, usize, bool) {
    // Bounded work-list analysis for a category-1 subset. Unlike the earlier
    // linear pass, conditional branches now propagate heights to both successors
    // and require equal heights at merge points.
    #[derive(Clone, Copy)]
    struct Insn { len: usize, pop: usize, push: usize, branch: i8 }
    // branch: 0=fall through, 1=conditional, 2=unconditional, 3=terminal
    let mut instructions = BTreeMap::<usize, Insn>::new();
    let mut switch_targets = BTreeMap::<usize, Vec<usize>>::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let insn = match op {
            0xaa | 0xab => {
                let padding = (4 - ((pc + 1) % 4)) % 4;
                let base = pc.checked_add(1 + padding).ok_or(()) ;
                let Ok(base) = base else { return (0,0,false); };
                let Some(header_end) = base.checked_add(if op == 0xaa { 12 } else { 8 }) else { return (0,0,false); };
                if header_end > code.len() { return (0,0,false); }
                let default = i32::from_be_bytes(code[base..base+4].try_into().unwrap());
                let mut targets = Vec::new();
                let Some(default_target) = (pc as i64).checked_add(default as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                targets.push(default_target);
                let payload_bytes = if op == 0xaa {
                    let low = i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                    let high = i32::from_be_bytes(code[base+8..base+12].try_into().unwrap());
                    if high < low { return (0,0,false); }
                    let count = (high as i64) - (low as i64) + 1;
                    let Ok(count) = usize::try_from(count) else { return (0,0,false); };
                    let Some(bytes) = count.checked_mul(4) else { return (0,0,false); };
                    let Some(end) = header_end.checked_add(bytes) else { return (0,0,false); };
                    if end > code.len() { return (0,0,false); }
                    for chunk in code[header_end..end].chunks_exact(4) {
                        let offset = i32::from_be_bytes(chunk.try_into().unwrap());
                        let Some(target) = (pc as i64).checked_add(offset as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                        targets.push(target);
                    }
                    bytes
                } else {
                    let pairs = i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                    if pairs < 0 { return (0,0,false); }
                    let Ok(count) = usize::try_from(pairs) else { return (0,0,false); };
                    let Some(bytes) = count.checked_mul(8) else { return (0,0,false); };
                    let Some(end) = header_end.checked_add(bytes) else { return (0,0,false); };
                    if end > code.len() { return (0,0,false); }
                    let mut previous_key = None;
                    for pair in code[header_end..end].chunks_exact(8) {
                        let key = i32::from_be_bytes(pair[0..4].try_into().unwrap());
                        if previous_key.is_some_and(|previous| key <= previous) { return (0,0,false); }
                        previous_key = Some(key);
                        let offset = i32::from_be_bytes(pair[4..8].try_into().unwrap());
                        let Some(target) = (pc as i64).checked_add(offset as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                        targets.push(target);
                    }
                    bytes
                };
                let Some(len) = 1usize.checked_add(padding).and_then(|v| v.checked_add(if op == 0xaa { 12 } else { 8 })).and_then(|v| v.checked_add(payload_bytes)) else { return (0,0,false); };
                switch_targets.insert(pc, targets);
                Insn { len, pop:1, push:0, branch:4 }
            }
            0x00 => Insn { len:1,pop:0,push:0,branch:0 },
            0x01..=0x08 | 0x0b..=0x0d => Insn { len:1,pop:0,push:1,branch:0 },
            0x10 => Insn { len:2,pop:0,push:1,branch:0 },
            0x11 => Insn { len:3,pop:0,push:1,branch:0 },
            0x15 | 0x17 | 0x19 => Insn { len:2,pop:0,push:1,branch:0 },
            0x36 | 0x38 | 0x3a => Insn { len:2,pop:1,push:0,branch:0 },
            0x1a..=0x1d | 0x22..=0x25 | 0x2a..=0x2d => Insn { len:1,pop:0,push:1,branch:0 },
            0x3b..=0x3e | 0x43..=0x46 | 0x4b..=0x4e => Insn { len:1,pop:1,push:0,branch:0 },
            0x2e | 0x30 | 0x32..=0x35 => Insn { len:1,pop:2,push:1,branch:0 },
            0x4f | 0x51 | 0x53..=0x56 => Insn { len:1,pop:3,push:0,branch:0 },
            0x57 => Insn { len:1,pop:1,push:0,branch:0 },
            0x59 => Insn { len:1,pop:1,push:2,branch:0 },
            0x5f => Insn { len:1,pop:2,push:2,branch:0 },
            0x60 | 0x62 | 0x64 | 0x66 | 0x68 | 0x6a | 0x6c | 0x6e | 0x70 | 0x72 | 0x78 | 0x7a | 0x7c | 0x7e | 0x80 | 0x82 => Insn { len:1,pop:2,push:1,branch:0 },
            0x74 | 0x76 => Insn { len:1,pop:1,push:1,branch:0 },
            0x84 => Insn { len:3,pop:0,push:0,branch:0 },
            0x86 | 0x8b | 0x91..=0x93 => Insn { len:1,pop:1,push:1,branch:0 },
            0x95 | 0x96 => Insn { len:1,pop:2,push:1,branch:0 },
            0x99..=0x9e | 0xc6 | 0xc7 => Insn { len:3,pop:1,push:0,branch:1 },
            0x9f..=0xa6 => Insn { len:3,pop:2,push:0,branch:1 },
            0xa7 => Insn { len:3,pop:0,push:0,branch:2 },
            0xc8 => Insn { len:5,pop:0,push:0,branch:2 },
            0xb1 => Insn { len:1,pop:0,push:0,branch:3 },
            0xac | 0xae | 0xb0 => Insn { len:1,pop:1,push:0,branch:3 },
            0xb2..=0xb5 => {
                let Some(pool) = pool else { return (0,0,false); };
                let Some((len,pop,push)) = field_instruction_stack_effect(op,code,pc,pool) else { return (0,0,false); };
                Insn { len, pop, push, branch:0 }
            }
            0xb6..=0xb9 | 0xba => {
                let Some(pool) = pool else { return (0,0,false); };
                let Some((len,pop,push)) = invocation_instruction_stack_effect(op,code,pc,pool) else { return (0,0,false); };
                Insn { len, pop, push, branch:0 }
            }
            0xad | 0xaf | 0xa8 | 0xa9 | 0xbb..=0xc5 | 0xc9 => return (0,0,false),
            0x16 | 0x18 | 0x1e..=0x21 | 0x26..=0x29 | 0x2f | 0x31 | 0x37 | 0x39 | 0x3f..=0x42 | 0x47..=0x4a | 0x50 | 0x52 => return (0,0,false),
            _ => return (0,0,false),
        };
        if pc.checked_add(insn.len).is_none_or(|end| end > code.len()) { return (0,0,false); }
        instructions.insert(pc,insn);
        pc += insn.len;
    }
    let mut heights = BTreeMap::<usize,usize>::new();
    let mut pending = vec![0usize];
    heights.insert(0,0);
    let mut maximum=0usize;
    let mut underflows=0usize;
    let mut complete=true;
    // JVM exception handlers begin with exactly one category-1 exception
    // reference on the operand stack. Seed valid handler entries accordingly.
    for &(_, _, handler) in exception_ranges {
        if !instructions.contains_key(&handler) {
            complete=false;
            continue;
        }
        maximum=maximum.max(1);
        match heights.get(&handler) {
            Some(existing) if *existing!=1 => complete=false,
            Some(_) => {},
            None => { heights.insert(handler,1); pending.push(handler); }
        }
    }
    let mut steps=0usize;
    while let Some(at)=pending.pop() {
        steps+=1;
        if steps>instructions.len().saturating_mul(8).max(8) { complete=false; break; }
        let Some(insn)=instructions.get(&at).copied() else { complete=false; continue; };
        let mut height=heights[&at];
        if height<insn.pop { underflows+=1; complete=false; continue; }
        height=height-insn.pop+insn.push;
        maximum=maximum.max(height);
        let mut successors=Vec::new();
        let next=at+insn.len;
        if insn.branch==0 || insn.branch==1 {
            if next<code.len() {
                successors.push(next);
            } else {
                // Reachable fall-through past the end of Code is malformed.
                complete=false;
            }
        }
        if insn.branch==4 {
            if let Some(targets)=switch_targets.get(&at) { successors.extend(targets.iter().copied()); }
            else { complete=false; }
        }
        if insn.branch==1 || insn.branch==2 {
            let offset=if code[at]==0xc8 {
                i32::from_be_bytes(code[at+1..at+5].try_into().unwrap()) as i64
            } else {
                i16::from_be_bytes([code[at+1],code[at+2]]) as i64
            };
            let target=(at as i64).checked_add(offset).and_then(|v|usize::try_from(v).ok());
            if let Some(target)=target { successors.push(target); } else { complete=false; }
        }
        for target in successors {
            if !instructions.contains_key(&target) { complete=false; continue; }
            match heights.get(&target) {
                Some(existing) if *existing!=height => complete=false,
                Some(_) => {},
                None => { heights.insert(target,height); pending.push(target); }
            }
        }
    }
    (maximum,underflows,complete)
}

fn scan_code_invocations(code:&[u8],pool:&[CpItem])->Vec<ClassMethodReference>{
    let mut found=Vec::new();let mut pc=0usize;
    while pc<code.len(){
        let op=code[pc];let mut len=match op{
            0x10|0x12|0x15..=0x19|0x36..=0x3a|0xa9|0xbc=>2,
            0x11|0x13|0x14|0x84|0x99..=0xa8|0xb2..=0xb8|0xbb|0xbd|0xc0|0xc1|0xc6|0xc7=>3,
            0xb9|0xba|0xc8|0xc9=>5,
            0xc5=>4,
            0xaa=>{
                let pad=(4-((pc+1)%4))%4;let base=pc+1+pad;
                if base+12>code.len(){break;}
                let low=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap()) as i64;
                let high=i32::from_be_bytes(code[base+8..base+12].try_into().unwrap()) as i64;
                let entries=high-low+1;
                if entries<=0 {break;}
                let Some(table_bytes)=usize::try_from(entries).ok().and_then(|v|v.checked_mul(4)) else {break;};
                let Some(total)=1usize.checked_add(pad).and_then(|v|v.checked_add(12)).and_then(|v|v.checked_add(table_bytes)) else {break;};
                total
            }
            0xab=>{
                let pad=(4-((pc+1)%4))%4;let base=pc+1+pad;
                if base+8>code.len(){break;}
                let pairs=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                if pairs<0{break;}
                let Some(pair_bytes)=usize::try_from(pairs).ok().and_then(|v|v.checked_mul(8)) else {break;};
                let Some(total)=1usize.checked_add(pad).and_then(|v|v.checked_add(8)).and_then(|v|v.checked_add(pair_bytes)) else {break;};
                total
            }
            0xc4=>{
                if pc+1>=code.len(){break;}
                if code[pc+1]==0x84{6}else{4}
            }
            _=>1
        };
        if op==0xb6||op==0xb7||op==0xb8||op==0xb9||op==0xba{
            if pc+2<code.len(){
                let index=u16::from_be_bytes([code[pc+1],code[pc+2]]);
                if let Some(reference)=resolve_invocation(pool,index){found.push(reference);}
            }
        }
        if len==0||pc.saturating_add(len)>code.len(){break;}
        pc+=len;
    }
    found
}

fn cp_class_name(pool: &[CpItem], index: u16) -> Result<String, String> {
    match pool.get(index as usize) {
        Some(CpItem::Class(name_index)) => cp_utf8(pool, *name_index),
        _ => Err(format!("Invalid CONSTANT_Class index {index}")),
    }
}

/// Extracts structural class metadata and direct symbolic method references.
/// It does not interpret bytecode control flow or prove that references execute.
pub fn inspect_class_structure(bytes: &[u8]) -> Result<ClassStructureReport, String> {
    if bytes.len() < 10 || bytes.get(0..4) != Some(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return Err("Invalid or truncated JVM CLASS header".to_owned());
    }
    let major_version = u16::from_be_bytes([bytes[6], bytes[7]]);
    let cp_count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut pool = vec![CpItem::Empty; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = *bytes.get(pos).ok_or("Truncated constant pool")?;
        pos += 1;
        let item = match tag {
            1 => {
                let len = class_u16(bytes, &mut pos)? as usize;
                let end = pos.checked_add(len).ok_or("UTF8 length overflow")?;
                let data = bytes.get(pos..end).ok_or("Truncated CONSTANT_Utf8")?;
                pos = end;
                CpItem::Utf8(String::from_utf8_lossy(data).into_owned())
            }
            7 => CpItem::Class(class_u16(bytes, &mut pos)?),
            9 | 10 | 11 => {
                let a = class_u16(bytes, &mut pos)?;
                let b = class_u16(bytes, &mut pos)?;
                CpItem::Ref(tag, a, b)
            }
            12 => CpItem::NameAndType(class_u16(bytes, &mut pos)?, class_u16(bytes, &mut pos)?),
            3 | 4 => { pos = pos.checked_add(4).ok_or("Constant offset overflow")?; CpItem::Other }
            5 | 6 => {
                pos = pos.checked_add(8).ok_or("Constant offset overflow")?;
                if pos > bytes.len() { return Err("Truncated wide constant".to_owned()); }
                pool[i] = CpItem::Other;
                i += 1;
                CpItem::Empty
            }
            8 | 16 | 19 | 20 => { class_u16(bytes, &mut pos)?; CpItem::Other }
            15 => { pos = pos.checked_add(3).ok_or("Constant offset overflow")?; CpItem::Other }
            17 => { pos = pos.checked_add(4).ok_or("Constant offset overflow")?; CpItem::Other }
            18 => { let _bootstrap=class_u16(bytes,&mut pos)?; CpItem::InvokeDynamic(class_u16(bytes,&mut pos)?) }
            _ => return Err(format!("Unknown constant-pool tag {tag}")),
        };
        if pos > bytes.len() { return Err("Constant pool exceeds CLASS file".to_owned()); }
        pool[i] = item;
        i += 1;
    }
    let _access_flags = class_u16(bytes, &mut pos)?;
    let this_class = class_u16(bytes, &mut pos)?;
    let super_class = class_u16(bytes, &mut pos)?;
    let class_name = cp_class_name(&pool, this_class)?;
    let super_name = if super_class == 0 { None } else { Some(cp_class_name(&pool, super_class)?) };
    let interface_count = class_u16(bytes, &mut pos)?;
    let mut interfaces = Vec::with_capacity(interface_count as usize);
    for _ in 0..interface_count {
        interfaces.push(cp_class_name(&pool, class_u16(bytes, &mut pos)?)?);
    }
    let fields_count = class_u16(bytes, &mut pos)?;
    let mut fields = Vec::with_capacity(fields_count as usize);
    for _ in 0..fields_count {
        let access_flags = class_u16(bytes, &mut pos)?;
        let name_index = class_u16(bytes, &mut pos)?;
        let descriptor_index = class_u16(bytes, &mut pos)?;
        let attribute_count = class_u16(bytes, &mut pos)?;
        let mut attributes = Vec::with_capacity(attribute_count as usize);
        let mut constant_value_index = None;
        let mut field_signature = None;
        for _ in 0..attribute_count {
            let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
            let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Field attribute offset overflow")?)
                .ok_or("Truncated field attribute length")?;
            let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid field attribute length")?);
            pos += 4;
            let end = pos.checked_add(attribute_length as usize).ok_or("Field attribute length overflow")?;
            if end > bytes.len() { return Err("Field attribute exceeds CLASS file".to_owned()); }
            if attribute_name == "ConstantValue" && attribute_length == 2 {
                constant_value_index = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            } else if attribute_name == "Signature" && attribute_length == 2 {
                let signature_index = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                field_signature = Some(cp_utf8(&pool, signature_index)?);
            }
            attributes.push(attribute_name);
            pos = end;
        }
        fields.push(ClassFieldInfo {
            name: cp_utf8(&pool, name_index)?,
            descriptor: cp_utf8(&pool, descriptor_index)?,
            access_flags,
            attributes,
            constant_value_index,
            signature: field_signature,
        });
    }
    let methods_count = class_u16(bytes, &mut pos)?;
    let mut methods = Vec::with_capacity(methods_count as usize);
    for _ in 0..methods_count {
        let access_flags = class_u16(bytes, &mut pos)?;
        let name_index = class_u16(bytes, &mut pos)?;
        let descriptor_index = class_u16(bytes, &mut pos)?;
        let attribute_count = class_u16(bytes, &mut pos)?;
        let mut attributes = Vec::with_capacity(attribute_count as usize);
        let mut code_attribute_bytes = None;
        let mut method_signature = None;
        let mut declared_exceptions = Vec::new();
        let mut invocations = Vec::new();
        let mut control_flow = None;
        for _ in 0..attribute_count {
            let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
            let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Method attribute offset overflow")?)
                .ok_or("Truncated method attribute length")?;
            let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid method attribute length")?);
            pos += 4;
            let end = pos.checked_add(attribute_length as usize).ok_or("Method attribute length overflow")?;
            if end > bytes.len() { return Err("Method attribute exceeds CLASS file".to_owned()); }
            if attribute_name == "Code" {
                code_attribute_bytes = Some(attribute_length);
                if attribute_length >= 8 {
                    let code_length = u32::from_be_bytes(bytes[pos+4..pos+8].try_into().map_err(|_| "Invalid Code length")?) as usize;
                    let code_start = pos + 8;
                    let code_end = code_start.checked_add(code_length).ok_or("Code length overflow")?;
                    if code_end > end { return Err("Code bytecode exceeds Code attribute".to_owned()); }
                    let code = &bytes[code_start..code_end];
                    invocations = scan_code_invocations(code, &pool);
                    // Parse exception_table before building the CFG so handler
                    // boundaries and exceptional edges participate in blocks.
                    let mut exception_ranges=Vec::new();
                    let mut invalid_catch_entries=0usize;
                    let mut exception_table_complete=true;
                    if code_end.saturating_add(2)<=end {
                        let count=u16::from_be_bytes([bytes[code_end],bytes[code_end+1]]) as usize;
                        let table_start=code_end+2;
                        if let Some(table_bytes)=count.checked_mul(8) {
                            if table_start.checked_add(table_bytes).is_some_and(|v|v<=end) {
                                for entry in 0..count {
                                    let at=table_start+entry*8;
                                    let start=u16::from_be_bytes([bytes[at],bytes[at+1]]) as usize;
                                    let finish=u16::from_be_bytes([bytes[at+2],bytes[at+3]]) as usize;
                                    let handler=u16::from_be_bytes([bytes[at+4],bytes[at+5]]) as usize;
                                    let catch_type=u16::from_be_bytes([bytes[at+6],bytes[at+7]]);
                                    if catch_type==0 || matches!(pool.get(catch_type as usize),Some(CpItem::Class(_))) {
                                        exception_ranges.push((start,finish,handler));
                                    } else { invalid_catch_entries+=1; }
                                }
                            } else { exception_table_complete=false; }
                        } else { exception_table_complete=false; }
                    } else { exception_table_complete=false; }
                    let mut cfg=analyze_jvm_control_flow_with_pool(code,&exception_ranges,Some(&pool));
                    cfg.exception_handler_count=exception_ranges.len()+invalid_catch_entries;
                    cfg.invalid_exception_ranges+=invalid_catch_entries;
                    cfg.complete &= exception_table_complete;
                    control_flow=Some(cfg);
                }
            }
            if attribute_name == "Signature" && attribute_length == 2 {
                let signature_index = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                method_signature = Some(cp_utf8(&pool, signature_index)?);
            } else if attribute_name == "Exceptions" && attribute_length >= 2 {
                let count = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if 2usize.saturating_add(count.saturating_mul(2)) == attribute_length as usize {
                    for exception_index in 0..count {
                        let at = pos + 2 + exception_index * 2;
                        let class_index = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
                        declared_exceptions.push(cp_class_name(&pool, class_index)?);
                    }
                }
            }
            attributes.push(attribute_name);
            pos = end;
        }
        methods.push(ClassMethodInfo {
            name: cp_utf8(&pool, name_index)?,
            descriptor: cp_utf8(&pool, descriptor_index)?,
            access_flags,
            attributes,
            code_attribute_bytes,
            signature: method_signature,
            declared_exceptions,
            invocations,
            control_flow,
        });
    }
    let class_attribute_count = class_u16(bytes, &mut pos)?;
    let mut class_attributes = Vec::with_capacity(class_attribute_count as usize);
    for _ in 0..class_attribute_count {
        let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
        let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Class attribute offset overflow")?)
            .ok_or("Truncated class attribute length")?;
        let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid class attribute length")?);
        pos += 4;
        let end = pos.checked_add(attribute_length as usize).ok_or("Class attribute length overflow")?;
        if end > bytes.len() { return Err("Class attribute exceeds CLASS file".to_owned()); }
        class_attributes.push(attribute_name);
        pos = end;
    }
    if pos != bytes.len() { return Err("Unexpected trailing bytes after CLASS attributes".to_owned()); }
    let mut method_references = Vec::new();
    for item in pool.iter() {
        if let CpItem::Ref(tag, class_index, nat_index) = item {
            let owner = cp_class_name(&pool, *class_index)?;
            if let Some(CpItem::NameAndType(name_index, desc_index)) = pool.get(*nat_index as usize) {
                method_references.push(ClassMethodReference {
                    owner,
                    name: cp_utf8(&pool, *name_index)?,
                    descriptor: cp_utf8(&pool, *desc_index)?,
                    kind: match tag { 10 => "method", 11 => "interface_method", _ => "field" }.to_owned(),
                });
            }
        }
    }
    Ok(ClassStructureReport {
        class_name, super_name, interfaces, method_references, fields, methods, fields_count, methods_count,
        class_attributes, major_version,
        limitations: vec![
            "Method-level invocation references are decoded from JVM Code instructions; control-flow execution is not evaluated.".to_owned(),
            "Only direct invoke instructions are linked; reflection, bootstrap behavior and runtime-generated calls may remain unresolved.".to_owned(),
            "Dynamic invocation targets and runtime-generated calls may not be resolved.".to_owned(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;




    #[test]
    fn reads_bounded_dotnet_metadata_root_and_stream_names() {
        let mut bytes = vec![0u8; 0x400];
        let section = PeSection {
            name: ".text".to_owned(), virtual_size: 0x300, virtual_address: 0x1000,
            raw_size: 0x200, raw_pointer: 0x200, characteristics: 0,
        };
        // CLR header points to the metadata root inside the same mapped section.
        bytes[0x208..0x20c].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(b"BSJB");
        bytes[0x30c..0x310].copy_from_slice(&4u32.to_le_bytes());
        bytes[0x310..0x314].copy_from_slice(b"v4\0\0");
        bytes[0x316..0x318].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x318..0x31c].copy_from_slice(&0x30u32.to_le_bytes());
        bytes[0x31c..0x320].copy_from_slice(&4u32.to_le_bytes());
        bytes[0x320..0x324].copy_from_slice(b"#~\0\0");
        let (version, streams, module_name, types) = inspect_dotnet_metadata(&bytes, &[section], Some(0x1000));
        assert_eq!(version.as_deref(), Some("v4"));
        assert_eq!(streams, vec!["#~".to_owned()]);
        assert_eq!(module_name, None);
        assert!(types.is_empty());
    }

    #[test]
    fn reads_tiny_and_fat_dotnet_method_body_sizes() {
        let section = PeSection {
            name: ".text".to_owned(), virtual_size: 0x100, virtual_address: 0x2000,
            raw_size: 0x100, raw_pointer: 0x20, characteristics: 0,
        };
        let mut image = vec![0u8; 0x120];
        image[0x20] = (2 << 2) | 0x2; // tiny header: two IL bytes
        assert_eq!(read_dotnet_method_body_size(&image, &[section.clone()], 0x2000), Some(2));
        image[0x21..0x26].copy_from_slice(&[0x16, 0x2A, 0x00, 0x00, 0x00]);
        assert_eq!(read_dotnet_method_il_prefix(&image, &[section.clone()], 0x2000).as_deref(), Some("16 2A"));
        assert_eq!(decode_dotnet_il_prefix(&image, &[section.clone()], 0x2000, &[], &[]).unwrap(), vec!["IL_0000: ldc.i4.0", "IL_0001: ret"]);
        // A MethodDef token operand should resolve to the bounded metadata name.
        image[0x40] = (6 << 2) | 0x2;
        image[0x41..0x47].copy_from_slice(&[0x28, 0x01, 0x00, 0x00, 0x06, 0x2A]);
        let names = vec![None, Some("TargetMethod".to_owned())];
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2020, &names, &[]).unwrap(),
            vec!["IL_0000: call 0x06000001 (TargetMethod)", "IL_0005: ret"]
        );
        // A MemberRef token should resolve through the bounded MemberRef name table.
        image[0x60] = (6 << 2) | 0x2;
        image[0x61..0x67].copy_from_slice(&[0x6F, 0x01, 0x00, 0x00, 0x0A, 0x2A]);
        let member_refs = vec![None, Some("ExternalCall".to_owned())];
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2040, &[], &member_refs).unwrap(),
            vec!["IL_0000: callvirt 0x0A000001 (ExternalCall)", "IL_0005: ret"]
        );
        // Common arithmetic and short conditional-branch opcodes retain instruction boundaries.
        image[0x80] = (7 << 2) | 0x2;
        image[0x81..0x88].copy_from_slice(&[0x1F, 0x07, 0x17, 0x58, 0x2D, 0x00, 0x2A]);
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2060, &[], &[]).unwrap(),
            vec![
                "IL_0000: ldc.i4.s 07", "IL_0002: ldc.i4.1", "IL_0003: add",
                "IL_0004: brtrue.s 00", "IL_0006: ret"
            ]
        );
        // Two-byte prefixes consume their metadata token before decoding the next instruction.
        image[0x90] = (7 << 2) | 0x2;
        image[0x91..0x98].copy_from_slice(&[0xFE, 0x16, 0x01, 0x00, 0x00, 0x01, 0x2A]);
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2070, &[], &[]).unwrap(),
            vec!["IL_0000: constrained. 01000001", "IL_0006: ret"]
        );
        image[0x30..0x32].copy_from_slice(&(3u16 << 12 | 0x3).to_le_bytes());
        image[0x34..0x38].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(read_dotnet_method_body_size(&image, &[section.clone()], 0x2010), Some(7));
        image[0x34..0x38].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        assert_eq!(read_dotnet_method_body_size(&image, &[section], 0x2010), None);
    }

    #[test]
    fn extracts_dotnet_type_and_method_names_from_metadata_tables() {
        let mut strings = vec![0u8];
        let module_name = strings.len(); strings.extend_from_slice(b"Sample.dll\0");
        let namespace = strings.len(); strings.extend_from_slice(b"Demo\0");
        let type_name = strings.len(); strings.extend_from_slice(b"Widget\0");
        let method_name = strings.len(); strings.extend_from_slice(b"Start\0");
        let mut tables = vec![0u8; 24];
        tables[4] = 2; // metadata tables major version
        tables[8..16].copy_from_slice(&((1u64 << 0) | (1u64 << 2) | (1u64 << 6)).to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes()); // Module rows
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeDef rows
        tables.extend_from_slice(&1u32.to_le_bytes()); // MethodDef rows
        // Module: Generation, Name, Mvid, EncId, EncBaseId
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(module_name as u16).to_le_bytes());
        tables.extend_from_slice(&[0u8; 6]);
        // TypeDef: Flags, Name, Namespace, Extends, FieldList, MethodList
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&(type_name as u16).to_le_bytes());
        tables.extend_from_slice(&(namespace as u16).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        // MethodDef: RVA, ImplFlags, Flags, Name, Signature, ParamList
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(method_name as u16).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        let types = parse_dotnet_type_rows(&tables, &strings, &[], &[]);
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].namespace, "Demo");
        assert_eq!(types[0].name, "Widget");
        assert_eq!(types[0].methods, vec!["Start"]);
        assert_eq!(types[0].method_rvas, vec![0]);
        assert_eq!(types[0].method_il_sizes, vec![None]);
        assert_eq!(types[0].method_il_prefixes, vec![None]);
        assert_eq!(types[0].method_il_instructions, vec![None]);
    }

    #[test]
    fn decodes_modified_utf8_class_names() {
        let decoded=decode_modified_utf8(&[0xC0,0x80,0xED,0xA0,0xBD,0xED,0xB8,0x80]);
        assert_eq!(decoded,"\0😀");
    }

    #[test]
    fn creates_recovered_gradle_project_from_decompiled_sources_and_assets() {
        let root=tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled_best/demo")).unwrap();
        fs::create_dir_all(root.path().join("assets")).unwrap();
        fs::create_dir_all(root.path().join("res/values")).unwrap();
        fs::write(root.path().join("decompiled_best/demo/Demo.java"),"package demo; class Demo {}").unwrap();
        fs::write(root.path().join("assets/icon.png"),b"png").unwrap();
        fs::write(root.path().join("res/values/strings.xml"),"<resources/>").unwrap();
        fs::write(root.path().join("library.jar"),b"jar").unwrap();
        let result=create_recovered_project(root.path()).unwrap();
        assert_eq!(result["java_files"],1);
        assert!(root.path().join("recovered_project/app/src/main/java/demo/Demo.java").is_file());
        assert!(root.path().join("recovered_project/app/src/main/assets/icon.png").is_file());
        assert!(root.path().join("recovered_project/recovered_payload/res/values/strings.xml").is_file());
        assert!(root.path().join("recovery_report.txt").is_file());
    }

    #[test]
    fn compares_decompiler_outputs_and_selects_highest_scoring_java() {
        let root=tempfile::tempdir().unwrap();
        for dir in ["decompiled","decompiled_vineflower","decompiled_procyon"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        fs::write(root.path().join("decompiled/Demo.java"),"class Demo {}").unwrap();
        fs::write(root.path().join("decompiled_vineflower/Demo.java"),"package demo;\npublic class Demo {\n void run() {}\n}").unwrap();
        fs::write(root.path().join("decompiled_procyon/Demo.java"),"decompilation failed").unwrap();
        let summary=compare_decompiler_outputs(root.path()).unwrap();
        assert_eq!(summary["best_count"],1);
        let best=fs::read_to_string(root.path().join("decompiled_best/Demo.java")).unwrap();
        assert!(best.contains("package demo;"));
        assert!(root.path().join("engine_comparison.csv").is_file());
    }

    #[test]
    fn copies_decompiler_fallback_only_from_known_output_roots(){
        let root=tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled_vineflower/pkg")).unwrap();
        fs::write(root.path().join("decompiled_vineflower/pkg/Fallback.java"),"class Fallback {}").unwrap();
        assert_eq!(copy_decompiler_fallback(root.path(),"pkg/Fallback.java").unwrap(),"pkg/Fallback.java");
        assert!(root.path().join("decompiled_procyon/pkg/Fallback.java").is_file());
        assert!(copy_decompiler_fallback(root.path(),"../outside.java").is_err());
    }

    #[test]
    fn writes_decompiler_java_with_safe_package_and_engine_paths(){
        let root=tempfile::tempdir().unwrap();
        let relative=write_decompiler_java(root.path(),"cfr","pkg/Demo","package sample.test;\npublic class Demo {}").unwrap();
        assert_eq!(relative,"sample/test/Demo.java");
        assert!(root.path().join("decompiled/sample/test/Demo.java").is_file());
        let dotted=write_decompiler_java(root.path(),"cfr","sample.pkg.Dotted","class Dotted {}").unwrap();
        assert_eq!(dotted,"sample/pkg/Dotted.java");
        assert!(write_decompiler_java(root.path(),"unknown","Demo","class Demo {}").is_err());
    }

    #[test]
    fn creates_procyon_class_index_with_only_class_entries(){
        let root=tempfile::tempdir().unwrap();
        let source=root.path().join("input");fs::create_dir_all(source.join("pkg")).unwrap();
        fs::write(source.join("pkg/Test.class"),[0xCA,0xFE,0xBA,0xBE]).unwrap();
        fs::write(source.join("readme.txt"),"not indexed").unwrap();
        let output=root.path().join("index.jar");
        let (count,bytes)=create_class_index_jar(&source,&output).unwrap();
        assert_eq!(count,1);assert_eq!(bytes,4);
        let mut archive=zip::ZipArchive::new(File::open(output).unwrap()).unwrap();
        assert_eq!(archive.len(),1);assert_eq!(archive.by_index(0).unwrap().name(),"pkg/Test.class");
    }

    #[test]
    fn writes_combined_protection_report_in_rust(){
        let root=tempfile::tempdir().unwrap();
        let report=ProtectionScanReport{
            classes_scanned:3,classes_with_parse_errors:1,
            indicators:vec![ProtectionIndicator{category:"reflection_dynamic_calls".to_owned(),matching_classes:2,matched_strings:vec!["java/lang/reflect".to_owned()]}],
            limitations:vec!["heuristic only".to_owned()],
        };
        let mut families=BTreeMap::new();families.insert("network".to_owned(),4);
        let graph=ClassGraphSummary{
            classes_parsed:3,classes_with_errors:1,methods:12,invocation_sites:8,
            internal_method_links:3,unresolved_method_links:5,entry_point_candidates:1,
            method_index_truncated:false,api_families:families,
            methods_with_code:0,methods_with_incomplete_cfg:0,total_basic_blocks:0,
            total_branches:0,total_conditional_branches:0,total_switches:0,invalid_branch_targets:0,
            total_exception_handlers:0,valid_exception_handlers:0,invalid_exception_ranges:0,total_exception_edges:0,
            methods_with_complete_stack_analysis:0,total_stack_underflows:0,max_observed_stack_height:0,
        };
        write_combined_protection_report(root.path(),&report,&graph).unwrap();
        let output=fs::read_to_string(root.path().join("protection_analysis_report.txt")).unwrap();
        assert!(output.contains("CLASS разобрано: 3"));
        assert!(output.contains("reflection_dynamic_calls: 2 классов"));
        assert!(output.contains("network: 4"));
        assert!(output.contains("JVM CONTROL-FLOW COVERAGE"));
        assert!(output.contains("\nJVM STACK-HEIGHT CHECK"));
        assert!(!output.contains("\\nJVM STACK-HEIGHT CHECK"));
        assert!(output.contains("Консервативных exception edges: 0"));
        assert!(output.contains("heuristic only"));
        assert!(output.contains("\nJVM STACK-HEIGHT CHECK"));
        assert!(!output.contains("\\nJVM STACK-HEIGHT CHECK"));
    }

    #[test]
    fn reads_class_bytes_with_magic_and_size_bounds(){
        let root=tempfile::tempdir().unwrap();
        let path=root.path().join("Sample.class");
        fs::write(&path,[0xCA,0xFE,0xBA,0xBE,0,0,0,52,0,1]).unwrap();
        assert_eq!(read_class_bytes_bounded(&path).unwrap().len(),10);
        let invalid=root.path().join("invalid.class");fs::write(&invalid,b"not class").unwrap();
        assert!(read_class_bytes_bounded(&invalid).is_err());
    }

    #[test]
    fn creates_valid_minimal_vineflower_sentinel_class() {
        let bytes=minimal_sentinel_class_bytes();
        let parsed=inspect_class_structure(&bytes).unwrap();
        assert_eq!(parsed.class_name,"bebebe/internal/MissingClassSentinel");
        assert_eq!(parsed.super_name.as_deref(),Some("java/lang/Object"));
    }

    #[test]
    fn builds_bounded_jvm_basic_blocks_for_conditional_and_goto_branches() {
        // iconst_0; ifeq +4; return; goto +3; return; return
        let code = [0x03, 0x99, 0x00, 0x04, 0xb1, 0xa7, 0x00, 0x03, 0xb1, 0xb1];
        let cfg = analyze_jvm_control_flow(&code);
        assert!(cfg.complete);
        assert_eq!(cfg.instruction_count, 6);
        assert_eq!(cfg.branch_count, 2);
        assert_eq!(cfg.conditional_branch_count, 1);
        // Leaders include the unreachable instruction following the second return.
        assert_eq!(cfg.basic_block_count, 5);
        assert_eq!(cfg.invalid_branch_targets, 0);
        assert_eq!(cfg.exception_handler_count, 0);
        assert_eq!(cfg.valid_exception_handlers, 0);
    }

    #[test]
    fn checks_linear_jvm_stack_height_and_underflow() {
        let valid = analyze_jvm_control_flow(&[0x04, 0x05, 0x60, 0x57, 0xb1]);
        assert!(valid.stack_analysis_complete);
        assert_eq!(valid.max_stack_height, 2);
        assert_eq!(valid.stack_underflow_count, 0);

        let invalid = analyze_jvm_control_flow(&[0x57, 0xb1]);
        assert!(!invalid.stack_analysis_complete);
        assert_eq!(invalid.stack_underflow_count, 1);

        // Reachable fall-through at the end of Code is not a valid method exit.
        let fallthrough = analyze_jvm_control_flow(&[0x00]);
        assert!(!fallthrough.stack_analysis_complete);
        // Conditional branch has a valid backward target but no fall-through instruction.
        let conditional_fallthrough = analyze_jvm_control_flow(&[0x03, 0x99, 0xff, 0xff]);
        assert!(!conditional_fallthrough.stack_analysis_complete);

        // Both conditional successors reach returns with the same stack height.
        let branched = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x04, 0x00, 0xb1, 0xb1]);
        assert!(branched.stack_analysis_complete);
        assert_eq!(branched.stack_underflow_count, 0);

        // The two paths reach the same return with different stack heights.
        let merge_conflict = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x07, 0x04, 0xa7, 0x00, 0x03, 0xb1]);
        assert!(!merge_conflict.stack_analysis_complete);
        let category_two = analyze_jvm_control_flow(&[0x09, 0x58, 0xb1]);
        assert!(!category_two.stack_analysis_complete);

        // iconst_1; istore_0; iload_0; iconst_2; iadd; ireturn
        let locals = analyze_jvm_control_flow(&[0x04, 0x3b, 0x1a, 0x05, 0x60, 0xac]);
        assert!(locals.stack_analysis_complete);
        assert_eq!(locals.max_stack_height, 2);
        assert_eq!(locals.stack_underflow_count, 0);

        // iconst_0; iconst_1; iaload; ireturn
        let array = analyze_jvm_control_flow(&[0x03, 0x04, 0x2e, 0xac]);
        assert!(array.stack_analysis_complete);
        assert_eq!(array.max_stack_height, 2);
        assert_eq!(array.stack_underflow_count, 0);

        // Both tableswitch outcomes reach the same return with an empty stack.
        let tableswitch = analyze_jvm_control_flow(&[
            0x03, 0xaa, 0, 0,
            0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 19,
            0xb1,
        ]);
        assert!(tableswitch.stack_analysis_complete);
        assert_eq!(tableswitch.max_stack_height, 1);

        // lookupswitch default and key target both reach the same return.
        let lookupswitch = analyze_jvm_control_flow(&[
            0x03, 0xab, 0, 0,
            0, 0, 0, 19, 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 19,
            0xb1,
        ]);
        assert!(lookupswitch.stack_analysis_complete);
        assert_eq!(lookupswitch.max_stack_height, 1);

        let malformed_switch = analyze_jvm_control_flow(&[0x03, 0xaa, 0, 0, 0, 0, 0, 0, 20]);
        assert!(!malformed_switch.stack_analysis_complete);
    }

    #[test]
    fn flags_invalid_jvm_branch_targets_without_panicking() {
        let cfg = analyze_jvm_control_flow(&[0xa7, 0x7f, 0xff]);
        assert!(cfg.complete);
        assert_eq!(cfg.invalid_branch_targets, 1);

        // A branch into the operand byte of its own instruction is invalid.
        let operand_target = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x02, 0xb1]);
        assert_eq!(operand_target.invalid_branch_targets, 1);
        assert!(!operand_target.stack_analysis_complete);
    }

    #[test]
    fn adds_exception_handler_blocks_and_edges_only_at_instruction_boundaries() {
        // nop; nop; return; handler: return
        let code=[0x00,0x00,0xb1,0x4b,0xb1];
        let cfg=analyze_jvm_control_flow_with_exceptions(&code,&[(0,2,3)]);
        assert!(cfg.complete);
        assert_eq!(cfg.exception_handler_count,1);
        assert_eq!(cfg.valid_exception_handlers,1);
        assert_eq!(cfg.invalid_exception_ranges,0);
        assert_eq!(cfg.exception_edge_count,1);
        assert_eq!(cfg.basic_block_count,3);
        assert!(cfg.stack_analysis_complete);
        assert_eq!(cfg.max_stack_height,1);
        assert_eq!(cfg.stack_underflow_count,0);

        let invalid=analyze_jvm_control_flow_with_exceptions(&[0x10,0x01,0x00,0xb1],&[(1,3,3)]);
        assert_eq!(invalid.valid_exception_handlers,0);
        assert_eq!(invalid.invalid_exception_ranges,1);
        assert_eq!(invalid.exception_edge_count,0);
    }

    #[test]
    fn decodes_method_invocations_from_bytecode() {
        let pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        let calls=scan_code_invocations(&[0xb8,0x00,0x01,0xb1],&pool);
        assert_eq!(calls.len(),1);
        assert_eq!(calls[0].owner,"sample/Target");
        assert_eq!(calls[0].name,"run");
    }

    #[test]
    fn accounts_for_resolved_jvm_invocation_stack_effects() {
        assert_eq!(method_descriptor_stack_effect("(IJLjava/lang/Object;[I)D", false), Some((5,2)));
        assert_eq!(method_descriptor_stack_effect("()V", true), Some((1,0)));
        assert_eq!(method_descriptor_stack_effect("([[[I)Ljava/lang/String;", false), Some((1,1)));
        assert_eq!(method_descriptor_stack_effect("(V)I", false), None);
        assert_eq!(method_descriptor_stack_effect("([V)V", false), None);
        assert_eq!(method_descriptor_stack_effect("(I)Vx", false), None);

        assert_eq!(field_descriptor_slots("J"), Some(2));
        assert_eq!(field_descriptor_slots("[[Ljava/lang/String;"), Some(1));
        assert_eq!(field_descriptor_slots("V"), None);
        assert_eq!(field_descriptor_slots("[V"), None);
        assert_eq!(field_descriptor_slots("L;"), None);

        let field_pool=vec![
            CpItem::Empty,
            CpItem::Ref(9,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("counter".to_owned()),
            CpItem::Utf8("I".to_owned())
        ];
        // getstatic #1; pop; return
        let getstatic=analyze_jvm_control_flow_with_pool(&[0xb2,0x00,0x01,0x57,0xb1],&[],Some(&field_pool));
        assert!(getstatic.stack_analysis_complete);
        assert_eq!(getstatic.max_stack_height,1);
        // aconst_null; getfield #1; ireturn
        let getfield=analyze_jvm_control_flow_with_pool(&[0x01,0xb4,0x00,0x01,0xac],&[],Some(&field_pool));
        assert!(getfield.stack_analysis_complete);
        assert_eq!(getfield.max_stack_height,1);
        // aconst_null; iconst_1; putfield #1; return
        let putfield=analyze_jvm_control_flow_with_pool(&[0x01,0x04,0xb5,0x00,0x01,0xb1],&[],Some(&field_pool));
        assert!(putfield.stack_analysis_complete);
        assert_eq!(putfield.max_stack_height,2);
        // iconst_1; putstatic #1; return
        let putstatic=analyze_jvm_control_flow_with_pool(&[0x04,0xb3,0x00,0x01,0xb1],&[],Some(&field_pool));
        assert!(putstatic.stack_analysis_complete);

        let pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("sum".to_owned()),
            CpItem::Utf8("(II)I".to_owned())
        ];
        // iconst_1; iconst_2; invokestatic #1; ireturn
        let static_call=analyze_jvm_control_flow_with_pool(&[0x04,0x05,0xb8,0x00,0x01,0xac],&[],Some(&pool));
        assert!(static_call.stack_analysis_complete);
        assert_eq!(static_call.max_stack_height,2);
        assert_eq!(static_call.stack_underflow_count,0);

        let instance_pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        // aconst_null; invokevirtual #1; return
        let virtual_call=analyze_jvm_control_flow_with_pool(&[0x01,0xb6,0x00,0x01,0xb1],&[],Some(&instance_pool));
        assert!(virtual_call.stack_analysis_complete);
        assert_eq!(virtual_call.max_stack_height,1);
        assert_eq!(virtual_call.stack_underflow_count,0);

        // Without a constant pool, invocation stack effects remain unknown.
        let unresolved=analyze_jvm_control_flow(&[0x01,0xb8,0x00,0x01,0xb1]);
        assert!(!unresolved.stack_analysis_complete);

        let interface_pool=vec![
            CpItem::Empty,
            CpItem::Ref(11,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("(I)V".to_owned())
        ];
        // aconst_null; iconst_1; invokeinterface #1, count=2, zero=0; return
        let interface_call=analyze_jvm_control_flow_with_pool(&[0x01,0x04,0xb9,0x00,0x01,0x02,0x00,0xb1],&[],Some(&interface_pool));
        assert!(interface_call.stack_analysis_complete);
        assert_eq!(interface_call.max_stack_height,2);

        let dynamic_pool=vec![
            CpItem::Empty,
            CpItem::InvokeDynamic(2),
            CpItem::NameAndType(3,4),
            CpItem::Utf8("bootstrapCall".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        // invokedynamic #1 with the two required zero bytes; return
        let dynamic_call=analyze_jvm_control_flow_with_pool(&[0xba,0x00,0x01,0x00,0x00,0xb1],&[],Some(&dynamic_pool));
        assert!(dynamic_call.stack_analysis_complete);

        let malformed_dynamic=analyze_jvm_control_flow_with_pool(&[0xba,0x00,0x01,0x01,0x00,0xb1],&[],Some(&dynamic_pool));
        assert!(!malformed_dynamic.stack_analysis_complete);
    }

    #[test]
    fn parses_class_structure_and_superclass() {
        let mut b = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,5];
        b.extend_from_slice(&[1,0,4,b'T',b'e',b's',b't']);
        b.extend_from_slice(&[7,0,1]);
        b.extend_from_slice(&[1,0,16]);
        b.extend_from_slice(b"java/lang/Object");
        b.extend_from_slice(&[7,0,3]);
        b.extend_from_slice(&[0,0x21,0,2,0,4,0,0,0,0,0,0,0,0]);
        let report = inspect_class_structure(&b).unwrap();
        assert_eq!(report.class_name, "Test");
        assert_eq!(report.super_name.as_deref(), Some("java/lang/Object"));
        assert_eq!(report.methods_count, 0);
        assert!(report.method_references.is_empty());
    }

    #[test]
    fn parses_method_signatures_and_attribute_metadata() {
        let mut b = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,16];
        b.extend_from_slice(&[1,0,4,b'T',b'e',b's',b't']);
        b.extend_from_slice(&[7,0,1]);
        b.extend_from_slice(&[1,0,16]);
        b.extend_from_slice(b"java/lang/Object");
        b.extend_from_slice(&[7,0,3]);
        b.extend_from_slice(&[1,0,3,b'r',b'u',b'n']);
        b.extend_from_slice(&[1,0,3,b'(',b')',b'V']);
        b.extend_from_slice(&[1,0,4,b'C',b'o',b'd',b'e']);
        b.extend_from_slice(&[1,0,5,b'v',b'a',b'l',b'u',b'e']);
        b.extend_from_slice(&[1,0,1,b'I']);
        b.extend_from_slice(&[1,0,9,b'S',b'i',b'g',b'n',b'a',b't',b'u',b'r',b'e']);
        b.extend_from_slice(&[1,0,19]);
        b.extend_from_slice(b"Ljava/lang/Integer;");
        b.extend_from_slice(&[1,0,10,b'E',b'x',b'c',b'e',b'p',b't',b'i',b'o',b'n',b's']);
        b.extend_from_slice(&[1,0,19]);
        b.extend_from_slice(b"java/lang/Exception");
        b.extend_from_slice(&[7,0,13]);
        b.extend_from_slice(&[1,0,21]);
        b.extend_from_slice(b"()Ljava/lang/Integer;");
        b.extend_from_slice(&[0,0x21,0,2,0,4,0,0,0,1]);
        b.extend_from_slice(&[0,1,0,8,0,9,0,1,0,10,0,0,0,2,0,11]);
        b.extend_from_slice(&[0,1,0,1,0,5,0,6,0,3]);
        b.extend_from_slice(&[0,7,0,0,0,1,0xB1]);
        b.extend_from_slice(&[0,10,0,0,0,2,0,15]);
        b.extend_from_slice(&[0,12,0,0,0,4,0,1,0,14]);
        b.extend_from_slice(&[0,0]);
        let report = inspect_class_structure(&b).unwrap();
        assert_eq!(report.fields.len(), 1);
        assert_eq!(report.fields[0].name, "value");
        assert_eq!(report.fields[0].descriptor, "I");
        assert_eq!(report.fields[0].signature.as_deref(), Some("Ljava/lang/Integer;"));
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.methods[0].name, "run");
        assert_eq!(report.methods[0].descriptor, "()V");
        assert_eq!(report.methods[0].attributes, vec!["Code", "Signature", "Exceptions"]);
        assert_eq!(report.methods[0].code_attribute_bytes, Some(1));
        assert_eq!(report.methods[0].signature.as_deref(), Some("()Ljava/lang/Integer;"));
        assert_eq!(report.methods[0].declared_exceptions, vec!["java/lang/Exception"]);
    }


    #[test]
    fn scans_protection_indicators_from_extracted_class_directory() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("classes")).unwrap();
        let mut bytes = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,2,1,0,24];
        bytes.extend_from_slice(b"java/lang/reflect/Method");
        fs::write(root.path().join("classes/Sample.class"), bytes).unwrap();
        let report = scan_class_directory_protection(root.path()).unwrap();
        assert_eq!(report.classes_scanned, 1);
        assert!(report.indicators.iter().any(|v| v.category == "reflection_dynamic_calls" && v.matching_classes == 1));
        assert!(root.path().join("protection_rust_report.txt").is_file());
    }

    #[test]
    fn creates_module_inventory_reports_from_json_and_java() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled/example")).unwrap();
        fs::write(root.path().join("catalog.json"), r#"{"modules":[{"name":"AuraModule","category":"Combat","premium":true}]}"#).unwrap();
        fs::write(root.path().join("decompiled/example/AuraModule.java"), "class AuraModule { void run() {} }").unwrap();
        fs::write(root.path().join("decompiled/example/Speed.java"), "class Speed {}").unwrap();
        let summary = analyze_module_inventory(root.path()).unwrap();
        assert_eq!(summary.catalog_items, 1);
        assert_eq!(summary.matched_by_path, 1);
        assert_eq!(summary.heuristic_categories.get("Movement").unwrap().len(), 1);
        assert!(root.path().join("module_inventory.csv").is_file());
        assert!(root.path().join("module_inventory.html").is_file());
        assert!(root.path().join("module_categories_report.txt").is_file());
    }

    #[test]
    fn parses_jar_manifest_attributes_and_continuations() {
        let manifest = parse_jar_manifest("Manifest-Version: 1.0\r\nMain-Class: example.Main\r\nLong-Value: first\r\n second\r\n\r\nName: ignored\r\n");
        assert_eq!(manifest.main_attributes.get("main-class").unwrap(), "example.Main");
        assert_eq!(manifest.main_attributes.get("long-value").unwrap(), "firstsecond");
        assert!(!manifest.main_attributes.contains_key("name"));
    }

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
    fn extracts_only_safe_allowlisted_resources_from_zip() {
        use std::io::Cursor;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("assets/icon.png", options).unwrap();
            writer.write_all(b"image-data").unwrap();
            writer.start_file("classes.dex", options).unwrap();
            writer.write_all(b"dex-data").unwrap();
            writer.start_file("../escape.png", options).unwrap();
            writer.write_all(b"outside").unwrap();
            writer.finish().unwrap();
        }
        let temp = tempfile::tempdir().unwrap();
        let count = extract_resources(Cursor::new(cursor.into_inner()), temp.path()).unwrap();
        assert_eq!(count, 1);
        assert_eq!(fs::read(temp.path().join("assets/icon.png")).unwrap(), b"image-data");
        assert!(!temp.path().join("classes.dex").exists());
        assert!(!temp.path().parent().unwrap().join("escape.png").exists());
    }

    #[test]
    fn rejects_zip_output_inside_resource_source() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("icon.png"), b"png").unwrap();
        let output = source.path().join("export.zip");
        let error = create_resource_zip(source.path(), &output).unwrap_err();
        assert!(error.contains("outside the resource source directory"));
        assert!(!output.exists());
    }

    #[test]
    fn compares_directories_and_generates_statistics_and_dependency_reports() {
        let a=tempfile::tempdir().unwrap(); let b=tempfile::tempdir().unwrap(); let out=tempfile::tempdir().unwrap();
        fs::create_dir_all(a.path().join("pkg")).unwrap(); fs::create_dir_all(b.path().join("pkg")).unwrap();
        fs::write(a.path().join("pkg/A.class"),b"old").unwrap();
        fs::write(b.path().join("pkg/A.class"),b"new").unwrap();
        fs::write(b.path().join("pkg/B.class"),b"added").unwrap();
        fs::write(b.path().join("Sample.java"),"package demo;\nclass Sample { void run() {} }").unwrap();
        let cmp=compare_directories(a.path(),b.path(),out.path()).unwrap();
        assert_eq!(cmp.added,2); assert_eq!(cmp.changed,1);
        let stats=analyze_directory_reports(b.path()).unwrap();
        assert_eq!(stats.class_files,2);
        assert!(b.path().join("statistics_report.txt").is_file());
        assert!(b.path().join("dependency_report.txt").is_file());
        assert_eq!(search_directory_text(b.path(),"Sample").unwrap().len(),1);
        assert_eq!(list_directory_files(b.path(),"class").unwrap().len(),2);
    }

    #[test]
    fn lists_multiple_extensions_in_one_traversal() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("A.CLASS"), b"class").unwrap();
        fs::write(root.path().join("lib.jar"), b"jar").unwrap();
        fs::write(root.path().join("readme.txt"), b"text").unwrap();
        let found = list_directory_files(root.path(), "class, jar").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|path| path.eq_ignore_ascii_case("A.CLASS")));
        assert!(found.iter().any(|path| path == "lib.jar"));
    }

    #[test]
    fn extracts_archive_entries_with_path_traversal_rejected() {
        let mut writer=zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options=zip::write::SimpleFileOptions::default();
        writer.start_file("safe/data.txt",options).unwrap();
        writer.write_all(b"ok").unwrap();
        writer.start_file("../escape.txt",options).unwrap();
        writer.write_all(b"no").unwrap();
        let data=writer.finish().unwrap().into_inner();
        let out=tempfile::tempdir().unwrap();
        let count=extract_archive_all(std::io::Cursor::new(data),out.path()).unwrap();
        assert_eq!(count,1);
        assert_eq!(fs::read(out.path().join("safe/data.txt")).unwrap(),b"ok");
        assert!(!out.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn extracts_safe_archive_entries_and_skips_traversal() {
        let mut writer=zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options=zip::write::SimpleFileOptions::default();
        writer.start_file("nested/value.txt",options).unwrap();
        writer.write_all(b"safe").unwrap();
        writer.start_file("../outside.txt",options).unwrap();
        writer.write_all(b"unsafe").unwrap();
        let data=writer.finish().unwrap().into_inner();
        let out=tempfile::tempdir().unwrap();
        let extracted=extract_archive_all(std::io::Cursor::new(data),out.path()).unwrap();
        assert_eq!(extracted,1);
        assert_eq!(fs::read(out.path().join("nested/value.txt")).unwrap(),b"safe");
    }

    #[test]
    fn creates_zip_with_only_allowlisted_resources() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("assets")).unwrap();
        fs::write(source.path().join("assets/icon.png"), b"png-data").unwrap();
        fs::write(source.path().join("classes.dex"), b"dex-data").unwrap();
        let output = tempfile::NamedTempFile::new().unwrap();
        let (count, bytes) = create_resource_zip(source.path(), output.path()).unwrap();
        assert_eq!(count, 1);
        assert_eq!(bytes, 8);
        let file = File::open(output.path()).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        assert_eq!(archive.len(), 1);
        let mut icon = archive.by_name("assets/icon.png").unwrap();
        let mut content = Vec::new();
        icon.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"png-data");
    }

    #[test]
    fn executable_extensions_are_not_resource_exports() {
        assert!(!is_allowed_resource("classes.dex"));
        assert!(!is_allowed_resource("payload.class"));
        assert!(!is_allowed_resource("nested/app.apk"));
        assert!(is_allowed_resource("assets/icon.png"));
    }

    #[test]
    fn parses_minimal_pe64_dll_headers() {
        let mut bytes = vec![0u8; 0x80 + 4 + 20 + 240 + 40];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&(0x8664u16).to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&(1u16).to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&(240u16).to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&(0x2000u16).to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&(0x20bu16).to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&(3u16).to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&(16u32).to_le_bytes());
        let report = parse_pe_headers(&bytes).unwrap();
        assert_eq!(report.machine_name, "x86_64");
        assert!(report.is_64_bit);
        assert!(report.is_dll);
        assert_eq!(report.section_count, 1);
        assert!(report.imports.is_empty());
        assert!(report.exports.is_empty());
    }

    #[test]
    fn rejects_non_pe_dll_bytes() {
        assert!(parse_pe_headers(b"not a PE file").is_err());
    }

    fn parses_java_class_header() {
        let bytes = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 69, 0, 12];
        let header = parse_class_header(&bytes).unwrap();
        assert_eq!(header.major_version, 69);
        assert_eq!(header.constant_pool_count, 12);
    }
    #[test]
    fn parses_minimal_dex_header() {
        let mut bytes = vec![0u8; 0x70];
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        bytes[32..36].copy_from_slice(&(0x70u32).to_le_bytes());
        bytes[36..40].copy_from_slice(&(0x70u32).to_le_bytes());
        bytes[40..44].copy_from_slice(&(0x12345678u32).to_le_bytes());
        let header = parse_dex_header(&bytes).unwrap();
        assert_eq!(header.version, "035");
        assert_eq!(header.file_size, 0x70);
        assert_eq!(header.class_defs_size, 0);
    }

    #[test]
    fn rejects_truncated_dex_header() {
        assert!(parse_dex_header(b"dex\n035\0").is_err());
    }

}


#[derive(Debug, Clone, Serialize)]
pub struct ProtectionIndicator {
    pub category: String,
    pub matching_classes: usize,
    pub matched_strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectionScanReport {
    pub classes_scanned: usize,
    pub classes_with_parse_errors: usize,
    pub indicators: Vec<ProtectionIndicator>,
    pub limitations: Vec<String>,
}

const INDICATOR_RULES: &[(&str, &[&str])] = &[
    ("reflection_dynamic_calls", &["java/lang/reflect", "java/lang/invoke/methodhandles", "class.forname", "getdeclaredmethod"]),
    ("dynamic_code_loading", &["dalvik/system/dexclassloader", "java/net/urlclassloader", "defineclass", "loadclass"]),
    ("debugger_runtime_checks", &["android/os/debug", "isdebuggerconnected", "java/lang/management/managementfactory"]),
    ("integrity_digest", &["java/security/messagedigest", "checksums", "signature"]),
    ("crypto_transforms", &["javax/crypto/cipher", "javax/crypto/mac", "secretkeyfactory"]),
    ("native_linkage", &["native", "system.loadlibrary", "runtime.load"]),
    ("network_apis", &["java/net/socket", "java/net/http", "okhttp", "java/net/URLConnection"]),
];

/// Scans JVM CLASS constant-pool strings from a ZIP/JAR. Results are heuristic
/// indicators only: they do not prove a feature is active or absent.
pub fn scan_archive_protection<R: Read + Seek>(reader: R) -> Result<ProtectionScanReport, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }

    let mut report = ProtectionScanReport {
        classes_scanned: 0,
        classes_with_parse_errors: 0,
        indicators: INDICATOR_RULES.iter().map(|(category, _)| ProtectionIndicator {
            category: (*category).to_owned(),
            matching_classes: 0,
            matched_strings: Vec::new(),
        }).collect(),
        limitations: vec![
            "Constant-pool text matching is heuristic, not proof of runtime behavior.".to_owned(),
            "DEX bytecode, native machine code, runtime state, and remote components are not analyzed.".to_owned(),
            "No matching string does not prove that a capability or protection is absent.".to_owned(),
        ],
    };

    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") {
            continue;
        }
        let class_name = entry.name().to_owned();
        let declared = entry.size();
        if declared > 32 * 1024 * 1024 {
            report.classes_with_parse_errors += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(declared.min(4 * 1024 * 1024) as usize);
        entry.take(32 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS scan exceeds 512 MiB read limit".to_owned());
        }
        let parsed = match inspect_class_strings(&bytes, &class_name) {
            Ok(value) => value,
            Err(_) => {
                report.classes_with_parse_errors += 1;
                continue;
            }
        };
        report.classes_scanned += 1;
        let joined = parsed.utf8_constants.join("\\n").to_ascii_lowercase();
        for (indicator, (_, needles)) in report.indicators.iter_mut().zip(INDICATOR_RULES.iter()) {
            let mut found = false;
            for needle in *needles {
                if joined.contains(&needle.to_ascii_lowercase()) {
                    found = true;
                    if indicator.matched_strings.len() < 12 && !indicator.matched_strings.iter().any(|s| s == needle) {
                        indicator.matched_strings.push((*needle).to_owned());
                    }
                }
            }
            if found { indicator.matching_classes += 1; }
        }
    }
    Ok(report)
}

pub fn write_protection_report(report: &ProtectionScanReport, mut output: impl Write) -> Result<(), String> {
    writeln!(output, "BEBEBE X · Rust protection indicators").map_err(|e| e.to_string())?;
    writeln!(output, "CLASS files parsed: {}", report.classes_scanned).map_err(|e| e.to_string())?;
    writeln!(output, "CLASS parse errors: {}", report.classes_with_parse_errors).map_err(|e| e.to_string())?;
    for indicator in &report.indicators {
        writeln!(output, "\n[{}] matching classes: {}", indicator.category, indicator.matching_classes)
            .map_err(|e| e.to_string())?;
        if indicator.matched_strings.is_empty() {
            writeln!(output, "  no constant-pool text indicators found").map_err(|e| e.to_string())?;
        } else {
            for value in &indicator.matched_strings {
                writeln!(output, "  - {}", value).map_err(|e| e.to_string())?;
            }
        }
    }
    writeln!(output, "\nLimitations:").map_err(|e| e.to_string())?;
    for note in &report.limitations {
        writeln!(output, "- {}", note).map_err(|e| e.to_string())?;
    }
    Ok(())
}


#[derive(Debug, Clone, Serialize)]
pub struct DexHeader {
    pub version: String,
    pub checksum: u32,
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub string_ids_size: u32,
    pub type_ids_size: u32,
    pub proto_ids_size: u32,
    pub field_ids_size: u32,
    pub method_ids_size: u32,
    pub class_defs_size: u32,
    pub data_size: u32,
}

/// Parses and validates the fixed 0x70-byte DEX header. This does not parse
/// instructions or infer runtime behavior.
pub fn parse_dex_header(bytes: &[u8]) -> Result<DexHeader, String> {
    if bytes.len() < 0x70 { return Err("DEX header is truncated".to_owned()); }
    if &bytes[0..4] != b"dex\n" || bytes[7] != 0 {
        return Err("Invalid DEX magic".to_owned());
    }
    if !bytes[4..7].iter().all(|b| b.is_ascii_digit()) {
        return Err("Invalid DEX version".to_owned());
    }
    let read_u32 = |offset: usize| -> u32 {
        u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
    };
    let file_size = read_u32(32);
    let header_size = read_u32(36);
    let endian_tag = read_u32(40);
    if header_size != 0x70 { return Err(format!("Unsupported DEX header size: {header_size}")); }
    if endian_tag != 0x12345678 && endian_tag != 0x78563412 {
        return Err(format!("Invalid DEX endian tag: 0x{endian_tag:08x}"));
    }
    if file_size < header_size || file_size as usize > bytes.len() {
        return Err("DEX declared file size is outside available data".to_owned());
    }
    let checked_section = |size_offset: usize, data_offset: usize, label: &str| -> Result<u32, String> {
        let count = read_u32(size_offset);
        let offset = read_u32(data_offset);
        if count == 0 {
            if offset != 0 { return Err(format!("DEX {label} offset is nonzero for empty section")); }
        } else if offset < header_size || offset >= file_size {
            return Err(format!("DEX {label} section offset is out of bounds"));
        }
        Ok(count)
    };
    Ok(DexHeader {
        version: String::from_utf8_lossy(&bytes[4..7]).into_owned(),
        checksum: read_u32(8),
        file_size,
        header_size,
        endian_tag,
        string_ids_size: checked_section(56, 60, "string_ids")?,
        type_ids_size: checked_section(64, 68, "type_ids")?,
        proto_ids_size: checked_section(72, 76, "proto_ids")?,
        field_ids_size: checked_section(80, 84, "field_ids")?,
        method_ids_size: checked_section(88, 92, "method_ids")?,
        class_defs_size: checked_section(96, 100, "class_defs")?,
        data_size: read_u32(104),
    })
}


#[derive(Debug, Clone, Serialize)]
pub struct DexEntryReport {
    pub entry_name: String,
    pub header: Option<DexHeader>,
    pub error: Option<String>,
}

/// Inspects DEX headers embedded in a ZIP/JAR without executing or modifying them.
pub fn inspect_archive_dex_headers<R: Read + Seek>(reader: R) -> Result<Vec<DexEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut reports = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".dex") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 128 * 1024 * 1024 {
            reports.push(DexEntryReport { entry_name, header: None, error: Some("DEX entry exceeds 128 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        entry.take(128 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("DEX read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("DEX header scan exceeds 512 MiB read limit".to_owned());
        }
        match parse_dex_header(&bytes) {
            Ok(header) => reports.push(DexEntryReport { entry_name, header: Some(header), error: None }),
            Err(error) => reports.push(DexEntryReport { entry_name, header: None, error: Some(error) }),
        }
    }
    Ok(reports)
}


#[derive(Debug, Clone, Serialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeReport {
    pub machine: u16,
    pub machine_name: String,
    pub is_64_bit: bool,
    pub section_count: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub is_dll: bool,
    pub subsystem: Option<u16>,
    pub clr_runtime_present: bool,
    pub dotnet_metadata_version: Option<String>,
    pub dotnet_metadata_streams: Vec<String>,
    pub dotnet_module_name: Option<String>,
    pub dotnet_types: Vec<DotNetTypeInfo>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<String>,
    pub sections: Vec<PeSection>,
    pub warnings: Vec<String>,
}


#[derive(Debug, Clone, Serialize)]
pub struct DotNetTypeInfo {
    pub namespace: String,
    pub name: String,
    pub methods: Vec<String>,
    pub method_rvas: Vec<u32>,
    pub method_il_sizes: Vec<Option<u32>>,
    pub method_il_prefixes: Vec<Option<String>>,
    pub method_il_instructions: Vec<Option<Vec<String>>>,
}

fn read_heap_index(bytes: &[u8], offset: usize, width: usize) -> Option<usize> {
    match width {
        2 => read_u16_le(bytes, offset).ok().map(|v| v as usize),
        4 => read_u32_le(bytes, offset).ok().map(|v| v as usize),
        _ => None,
    }
}

fn heap_string(heap: &[u8], index: usize, limit: usize) -> Option<String> {
    if index == 0 { return Some(String::new()); }
    let tail = heap.get(index..)?;
    let len = tail.iter().take(limit).position(|b| *b == 0)?;
    let value = String::from_utf8_lossy(&tail[..len]).into_owned();
    if value.chars().any(|c| c.is_control()) { None } else { Some(value) }
}

/// Reads TypeDef and MethodDef names from bounded ECMA-335 metadata tables.
fn parse_dotnet_type_rows(tables: &[u8], strings: &[u8], image: &[u8], sections: &[PeSection]) -> Vec<DotNetTypeInfo> {
    if tables.len() < 24 { return Vec::new(); }
    let heap_sizes = tables[6];
    let str_w = if heap_sizes & 1 != 0 { 4 } else { 2 };
    let guid_w = if heap_sizes & 2 != 0 { 4 } else { 2 };
    let blob_w = if heap_sizes & 4 != 0 { 4 } else { 2 };
    let valid = u64::from_le_bytes(tables[8..16].try_into().unwrap());
    let mut counts = [0u32; 64];
    let mut cursor = 24usize;
    for id in 0..64 {
        if valid & (1u64 << id) != 0 {
            let Some(count) = read_u32_le(tables, cursor).ok() else { return Vec::new(); };
            if count > 1_000_000 { return Vec::new(); }
            counts[id] = count;
            cursor = match cursor.checked_add(4) { Some(v) => v, None => return Vec::new() };
        }
    }
    let index_w = |table: usize| if counts[table] < 65_536 { 2usize } else { 4usize };
    let coded_w = |max_rows: u32, tag_bits: u32| if max_rows < (1u32 << (16 - tag_bits)) { 2usize } else { 4usize };
    let resolution_scope_w = coded_w(*[counts[0], counts[26], counts[35], counts[1]].iter().max().unwrap(), 2);
    let typedef_or_ref_w = coded_w(*[counts[2], counts[1], counts[27]].iter().max().unwrap(), 2);
    let member_ref_parent_w = coded_w(*[counts[2], counts[1], counts[26], counts[6], counts[27]].iter().max().unwrap(), 3);
    let row_sizes = [
        2 + str_w + 3 * guid_w,
        resolution_scope_w + 2 * str_w,
        4 + 2 * str_w + typedef_or_ref_w + index_w(4) + index_w(6),
        index_w(4),
        2 + str_w + blob_w,
        index_w(6),
        8 + str_w + blob_w + index_w(8),
        index_w(4),
        4 + str_w + blob_w,
        index_w(2) + typedef_or_ref_w,
        member_ref_parent_w + str_w + blob_w,
    ];
    let mut offsets = [0usize; 11];
    let mut table_cursor = cursor;
    for id in 0..11 {
        offsets[id] = table_cursor;
        let size = match row_sizes[id].checked_mul(counts[id] as usize)
            .and_then(|v| table_cursor.checked_add(v)) { Some(v) => v, None => return Vec::new() };
        table_cursor = size;
    }
    // Unoptimized #- metadata may contain FieldPtr/MethodPtr indirection tables.
    // Keep this first implementation conservative rather than mislabeling rows.
    if counts[2] == 0 || counts[6] == 0 || counts[3] != 0 || counts[5] != 0 { return Vec::new(); }
    if table_cursor > tables.len() { return Vec::new(); }
    let mut member_ref_names = vec![None; (counts[10] as usize).min(65_536) + 1];
    for rid in 1..member_ref_names.len() {
        let row = offsets[10] + (rid - 1) * row_sizes[10];
        let Some(name_idx) = read_heap_index(tables, row + member_ref_parent_w, str_w) else { break; };
        member_ref_names[rid] = heap_string(strings, name_idx, 512).filter(|name| !name.is_empty());
    }
    let type_row = row_sizes[2];
    let method_row = row_sizes[6];
    let method_name_offset = 8;
    // Build a bounded MethodDef RID -> name table for resolving 0x06xxxxxx IL tokens.
    let mut method_token_names = vec![None; (counts[6] as usize).min(65_536) + 1];
    for rid in 1..method_token_names.len() {
        let row = offsets[6] + (rid - 1) * method_row;
        let Some(name_idx) = read_heap_index(tables, row + method_name_offset, str_w) else { break; };
        method_token_names[rid] = heap_string(strings, name_idx, 512).filter(|name| !name.is_empty());
    }
    let mut parsed = Vec::new();
    let mut total_methods = 0usize;
    for i in 0..(counts[2] as usize).min(256) {
        let row = offsets[2] + i * type_row;
        let Some(name_idx) = read_heap_index(tables, row + 4, str_w) else { break; };
        let Some(ns_idx) = read_heap_index(tables, row + 4 + str_w, str_w) else { break; };
        let Some(method_start) = read_heap_index(tables, row + 4 + 2 * str_w + typedef_or_ref_w + index_w(4), index_w(6)) else { break; };
        let method_end = if i + 1 < counts[2] as usize {
            let next = offsets[2] + (i + 1) * type_row;
            read_heap_index(tables, next + 4 + 2 * str_w + typedef_or_ref_w + index_w(4), index_w(6)).unwrap_or(counts[6] as usize + 1)
        } else { counts[6] as usize + 1 };
        let Some(name) = heap_string(strings, name_idx, 512) else { continue; };
        let Some(namespace) = heap_string(strings, ns_idx, 512) else { continue; };
        if name.is_empty() { continue; }
        let mut methods = Vec::new();
        let mut method_rvas = Vec::new();
        let mut method_il_sizes = Vec::new();
        let mut method_il_prefixes = Vec::new();
        let mut method_il_instructions = Vec::new();
        let first = method_start.max(1);
        let last = method_end.min(counts[6] as usize + 1);
        if first <= last {
            for method_index in first..last {
                if methods.len() >= 64 || total_methods >= 2048 { break; }
                let mrow = offsets[6] + (method_index - 1) * method_row;
                let Some(method_rva) = read_u32_le(tables, mrow).ok() else { break; };
                let Some(method_name_idx) = read_heap_index(tables, mrow + method_name_offset, str_w) else { break; };
                if let Some(method_name) = heap_string(strings, method_name_idx, 512) {
                    if !method_name.is_empty() {
                        methods.push(method_name);
                        method_rvas.push(method_rva);
                        method_il_sizes.push(read_dotnet_method_body_size(image, sections, method_rva));
                        method_il_prefixes.push(read_dotnet_method_il_prefix(image, sections, method_rva));
                        method_il_instructions.push(read_dotnet_method_il_prefix(image, sections, method_rva).and_then(|_| decode_dotnet_il_prefix(image, sections, method_rva, &method_token_names, &member_ref_names)));
                        total_methods += 1;
                    }
                }
            }
        }
        parsed.push(DotNetTypeInfo { namespace, name, methods, method_rvas, method_il_sizes, method_il_prefixes, method_il_instructions });
    }
    parsed
}

#[derive(Debug, Clone, Serialize)]
pub struct PeImport {
    pub library: String,
    pub functions: Vec<String>,
}

fn pe_rva_to_offset(rva: u32, sections: &[PeSection], bytes_len: usize) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address && rva - section.virtual_address < span {
            let delta = (rva - section.virtual_address) as usize;
            if delta >= section.raw_size as usize { return None; }
            let offset = (section.raw_pointer as usize).checked_add(delta)?;
            return (offset < bytes_len).then_some(offset);
        }
    }
    ((rva as usize) < bytes_len).then_some(rva as usize)
}

fn read_c_string(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let end = tail.iter().take(max_len).position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let end = offset.checked_add(2).ok_or("PE offset overflow")?;
    let slice = bytes.get(offset..end).ok_or("PE structure truncated")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("PE offset overflow")?;
    let slice = bytes.get(offset..end).ok_or("PE structure truncated")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}



/// Returns the declared IL code size from a tiny or fat CLR method header.
/// This reads bytes only; it never executes the method.
/// Returns a small hexadecimal prefix of a method's IL byte stream for inspection only.
/// This is deliberately not presented as decoded instructions or source code.
fn read_dotnet_method_il_prefix(image: &[u8], sections: &[PeSection], method_rva: u32) -> Option<String> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    let (header_bytes, code_size) = match first & 0x3 {
        0x2 => (1usize, (first >> 2) as usize),
        0x3 => {
            let flags_size = read_u16_le(image, offset).ok()?;
            let dwords = (flags_size >> 12) as usize;
            if dwords < 3 || dwords > 15 { return None; }
            let header = dwords.checked_mul(4)?;
            let size = read_u32_le(image, offset.checked_add(4)?).ok()? as usize;
            if size > 1024 * 1024 { return None; }
            (header, size)
        }
        _ => return None,
    };
    let start = offset.checked_add(header_bytes)?;
    let end = start.checked_add(code_size)?.min(image.len());
    if start > end { return None; }
    let bytes = &image[start..end.min(start.saturating_add(24))];
    if bytes.is_empty() { return None; }
    Some(bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "))
}

fn read_dotnet_method_body_size(image: &[u8], sections: &[PeSection], method_rva: u32) -> Option<u32> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    match first & 0x3 {
        0x2 => Some((first >> 2) as u32),
        0x3 => {
            let flags_size = read_u16_le(image, offset).ok()?;
            let header_dwords = (flags_size >> 12) as usize;
            if header_dwords < 3 || header_dwords > 15 { return None; }
            let header_bytes = header_dwords.checked_mul(4)?;
            offset.checked_add(header_bytes)?.checked_sub(1)?;
            let code_size = read_u32_le(image, offset + 4).ok()?;
            if code_size > 1024 * 1024 { return None; }
            let code_start = offset.checked_add(header_bytes)?;
            let code_end = code_start.checked_add(code_size as usize)?;
            if code_end > image.len() { return None; }
            Some(code_size)
        }
        _ => None,
    }
}

/// Decodes a bounded prefix of common ECMA-335 IL instructions. Unknown opcodes are
/// represented as bytes and decoding stops rather than guessing their operand width.
fn decode_dotnet_il_prefix(image: &[u8], sections: &[PeSection], method_rva: u32, method_token_names: &[Option<String>], member_ref_names: &[Option<String>]) -> Option<Vec<String>> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    let (header, size) = match first & 3 {
        2 => (1usize, (first >> 2) as usize),
        3 => {
            let flags = read_u16_le(image, offset).ok()?;
            let dwords = (flags >> 12) as usize;
            if dwords < 3 || dwords > 15 { return None; }
            (dwords.checked_mul(4)?, read_u32_le(image, offset.checked_add(4)?).ok()? as usize)
        }
        _ => return None,
    };
    if size > 1024 * 1024 { return None; }
    let start = offset.checked_add(header)?;
    let end = start.checked_add(size)?;
    let code = image.get(start..end)?;
    let mut pc = 0usize;
    let mut out = Vec::new();
    while pc < code.len() && out.len() < 32 {
        let at = pc;
        let op = code[pc]; pc += 1;
        let (name, operand) = if op == 0xFE {
            let second = *code.get(pc)?; pc += 1;
            let name = match second {
                0x00=>"arglist",0x01=>"ceq",0x02=>"cgt",0x03=>"cgt.un",0x04=>"clt",0x05=>"clt.un",
                0x06=>"ldftn",0x07=>"ldvirtftn",0x09=>"ldarg",0x0A=>"ldarga",0x0B=>"starg",
                0x0C=>"ldloc",0x0D=>"ldloca",0x0E=>"stloc",0x0F=>"localloc",0x11=>"endfilter",
                0x12=>"unaligned.",0x13=>"volatile.",0x14=>"tail.",0x15=>"initobj",0x16=>"constrained.",
                0x17=>"cpblk",0x18=>"initblk",0x19=>"no.",0x1A=>"rethrow",0x1C=>"sizeof",
                0x1D=>"refanytype",0x1E=>"readonly.",_=>break
            };
            let operand = match second {
                0x06|0x07|0x15|0x16|0x1C=>4usize,
                0x09..=0x0E=>2usize,
                0x12|0x19=>1usize,
                _=>0usize
            };
            (name, operand)
        } else {
            let name = match op {
                0x00=>"nop",0x01=>"break",0x02=>"ldarg.0",0x03=>"ldarg.1",0x04=>"ldarg.2",0x05=>"ldarg.3",
                0x06=>"ldloc.0",0x07=>"ldloc.1",0x08=>"ldloc.2",0x09=>"ldloc.3",0x0A=>"stloc.0",0x0B=>"stloc.1",0x0C=>"stloc.2",0x0D=>"stloc.3",
                0x0E=>"ldarg.s",0x0F=>"ldarga.s",0x10=>"starg.s",0x11=>"ldloc.s",0x12=>"ldloca.s",0x13=>"stloc.s",0x14=>"ldnull",0x15=>"ldc.i4.m1",
                0x16=>"ldc.i4.0",0x17=>"ldc.i4.1",0x18=>"ldc.i4.2",0x19=>"ldc.i4.3",0x1A=>"ldc.i4.4",0x1B=>"ldc.i4.5",0x1C=>"ldc.i4.6",0x1D=>"ldc.i4.7",0x1E=>"ldc.i4.8",
                0x1F=>"ldc.i4.s",0x20=>"ldc.i4",0x21=>"ldc.i8",0x22=>"ldc.r4",0x23=>"ldc.r8",0x25=>"dup",0x26=>"pop",0x27=>"jmp",0x28=>"call",0x29=>"calli",0x2A=>"ret",
                0x2B=>"br.s",0x2C=>"brfalse.s",0x2D=>"brtrue.s",0x2E=>"beq.s",0x2F=>"bge.s",0x30=>"bgt.s",0x31=>"ble.s",0x32=>"blt.s",0x33=>"bne.un.s",0x34=>"bge.un.s",0x35=>"bgt.un.s",0x36=>"ble.un.s",0x37=>"blt.un.s",
                0x38=>"br",0x39=>"brfalse",0x3A=>"brtrue",0x3B=>"beq",0x3C=>"bge",0x3D=>"bgt",0x3E=>"ble",0x3F=>"blt",0x40=>"bne.un",0x41=>"bge.un",0x42=>"bgt.un",0x43=>"ble.un",0x44=>"blt.un",0x45=>"switch",
                0x46=>"ldind.i1",0x47=>"ldind.u1",0x48=>"ldind.i2",0x49=>"ldind.u2",0x4A=>"ldind.i4",0x4B=>"ldind.u4",0x4C=>"ldind.i8",0x4D=>"ldind.i",0x4E=>"ldind.r4",0x4F=>"ldind.r8",0x50=>"ldind.ref",
                0x51=>"stind.ref",0x52=>"stind.i1",0x53=>"stind.i2",0x54=>"stind.i4",0x55=>"stind.i8",0x56=>"stind.r4",0x57=>"stind.r8",
                0x58=>"add",0x59=>"sub",0x5A=>"mul",0x5B=>"div",0x5C=>"div.un",0x5D=>"rem",0x5E=>"rem.un",0x5F=>"and",0x60=>"or",0x61=>"xor",0x62=>"shl",0x63=>"shr",0x64=>"shr.un",0x65=>"neg",0x66=>"not",
                0x67=>"conv.i1",0x68=>"conv.i2",0x69=>"conv.i4",0x6A=>"conv.i8",0x6B=>"conv.r4",0x6C=>"conv.r8",0x6D=>"conv.u4",0x6E=>"conv.u8",
                0x6F=>"callvirt",0x70=>"cpobj",0x71=>"ldobj",0x72=>"ldstr",0x73=>"newobj",0x74=>"castclass",0x75=>"isinst",0x76=>"conv.r.un",0x79=>"unbox",0x7A=>"throw",
                0x7B=>"ldfld",0x7C=>"ldflda",0x7D=>"stfld",0x7E=>"ldsfld",0x7F=>"ldsflda",0x80=>"stsfld",0x81=>"stobj",0x8C=>"box",0x8D=>"newarr",0x8E=>"ldlen",0x8F=>"ldelema",
                0x90=>"ldelem.i1",0x91=>"ldelem.u1",0x92=>"ldelem.i2",0x93=>"ldelem.u2",0x94=>"ldelem.i4",0x95=>"ldelem.u4",0x96=>"ldelem.i8",0x97=>"ldelem.i",0x98=>"ldelem.r4",0x99=>"ldelem.r8",0x9A=>"ldelem.ref",
                0x9B=>"stelem.i",0x9C=>"stelem.i1",0x9D=>"stelem.i2",0x9E=>"stelem.i4",0x9F=>"stelem.i8",0xA0=>"stelem.r4",0xA1=>"stelem.r8",0xA2=>"stelem.ref",0xA3=>"ldelem",0xA4=>"stelem",0xA5=>"unbox.any",
                0xB3=>"conv.ovf.i1",0xB4=>"conv.ovf.u1",0xB5=>"conv.ovf.i2",0xB6=>"conv.ovf.u2",0xB7=>"conv.ovf.i4",0xB8=>"conv.ovf.u4",0xB9=>"conv.ovf.i8",0xBA=>"conv.ovf.u8",
                0xC2=>"refanyval",0xC3=>"ckfinite",0xC6=>"mkrefany",0xD0=>"ldtoken",0xD1=>"conv.u2",0xD2=>"conv.u1",0xD3=>"conv.i",0xD4=>"conv.ovf.i",0xD5=>"conv.ovf.u",
                0xD6=>"add.ovf",0xD7=>"add.ovf.un",0xD8=>"mul.ovf",0xD9=>"mul.ovf.un",0xDA=>"sub.ovf",0xDB=>"sub.ovf.un",0xDC=>"endfinally",0xDD=>"leave",0xDE=>"leave.s",0xDF=>"stind.i",0xE0=>"conv.u",_=>break
            };
            let n = match op {
                0x0E..=0x13|0x1F|0x2B..=0x37|0xDE=>1,
                0x20|0x27..=0x29|0x38..=0x44|0x6F..=0x75|0x79|0x7B..=0x81|0x8C..=0x8D|0x8F|0xA3..=0xA5|0xC2|0xC6|0xD0|0xDD=>4,
                0x21|0x23=>8,0x22=>4,
                0x45=>{let count=read_u32_le(code,pc).ok()? as usize; 4usize.checked_add(count.checked_mul(4)?)?},
                _=>0
            };
            (name,n)
        };
        let operand_end=pc.checked_add(operand)?;
        let bytes=code.get(pc..operand_end)?;
        let rendered=if operand==0 {String::new()} else if operand==4 && matches!(op,0x28|0x6F|0x72|0x73) {
            let token=u32::from_le_bytes(bytes.try_into().ok()?);
            let table=(token >> 24) as u8; let rid=(token & 0x00FF_FFFF) as usize;
            if table==0x06 { method_token_names.get(rid).and_then(|v|v.as_deref()).map(|name|format!("0x{token:08X} ({name})")).unwrap_or_else(||format!("0x{token:08X}")) }
            else if table==0x0A { member_ref_names.get(rid).and_then(|v|v.as_deref()).map(|name|format!("0x{token:08X} ({name})")).unwrap_or_else(||format!("0x{token:08X}")) }
            else { format!("0x{token:08X}") }
        } else {bytes.iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join("")};
        out.push(if rendered.is_empty(){format!("IL_{at:04X}: {name}")}else{format!("IL_{at:04X}: {name} {rendered}")});
        pc=operand_end;
    }
    Some(out)
}

/// Reads the CLR metadata root and stream directory without interpreting or executing IL.
fn inspect_dotnet_metadata(bytes: &[u8], sections: &[PeSection], clr_rva: Option<u32>) -> (Option<String>, Vec<String>, Option<String>, Vec<DotNetTypeInfo>) {
    let empty = (None, Vec::new(), None, Vec::new());
    let Some(clr_rva) = clr_rva else { return empty; };
    let Some(clr_offset) = pe_rva_to_offset(clr_rva, sections, bytes.len()) else { return empty; };
    let Some(metadata_rva) = read_u32_le(bytes, clr_offset + 8).ok() else { return empty; };
    let Some(metadata_size) = read_u32_le(bytes, clr_offset + 12).ok() else { return empty; };
    if metadata_rva == 0 || metadata_size < 20 { return empty; }
    let Some(root) = pe_rva_to_offset(metadata_rva, sections, bytes.len()) else { return empty; };
    let Some(end) = root.checked_add((metadata_size as usize).min(16 * 1024 * 1024)) else { return empty; };
    if end > bytes.len() || bytes.get(root..root.saturating_add(4)) != Some(b"BSJB") { return empty; }
    let Some(version_len) = read_u32_le(bytes, root + 12).ok().map(|v| v as usize) else { return empty; };
    if version_len == 0 || version_len > 1024 { return empty; }
    let Some(version_start) = root.checked_add(16) else { return empty; };
    let Some(version_end) = version_start.checked_add(version_len) else { return empty; };
    if version_end > end { return empty; }
    let version = String::from_utf8_lossy(&bytes[version_start..version_end]).trim_matches(char::from(0)).trim().to_owned();
    let aligned = match version_end.checked_add(3) { Some(v) => v & !3, None => return empty };
    let stream_count = match read_u16_le(bytes, aligned + 2) { Ok(v) => v.min(32), Err(_) => return empty };
    let mut cursor = match aligned.checked_add(4) { Some(v) => v, None => return empty };
    let mut streams = Vec::new();
    let mut stream_ranges = BTreeMap::<String, (usize, usize)>::new();
    for _ in 0..stream_count {
        if cursor.checked_add(8).map_or(true, |v| v > end) { break; }
        let offset = match read_u32_le(bytes, cursor) { Ok(v) => v as usize, Err(_) => break };
        let size = match read_u32_le(bytes, cursor + 4) { Ok(v) => v as usize, Err(_) => break };
        cursor += 8;
        let name_tail = match bytes.get(cursor..end) { Some(v) => v, None => break };
        let name_len = match name_tail.iter().take(32).position(|b| *b == 0) { Some(v) => v, None => break };
        let name = String::from_utf8_lossy(&name_tail[..name_len]).to_string();
        let padded = (name_len + 1 + 3) & !3;
        cursor = match cursor.checked_add(padded) { Some(v) => v, None => break };
        if offset <= metadata_size as usize && size <= (metadata_size as usize).saturating_sub(offset)
            && !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic()) {
            streams.push(name.clone());
            stream_ranges.insert(name, (root.saturating_add(offset), size));
        }
    }
    let mut module_name = None;
    let mut dotnet_types = Vec::new();
    let tables = stream_ranges.get("#~").or_else(|| stream_ranges.get("#-")).copied();
    if let (Some((tables_start, tables_size)), Some((strings_start, strings_size))) = (tables, stream_ranges.get("#Strings").copied()) {
        if tables_size >= 24 && tables_start.checked_add(tables_size).map_or(false, |v| v <= end)
            && strings_start.checked_add(strings_size).map_or(false, |v| v <= end) {
            dotnet_types = parse_dotnet_type_rows(&bytes[tables_start..tables_start + tables_size], &bytes[strings_start..strings_start + strings_size], bytes, sections);
            let heap_sizes = bytes[tables_start + 6];
            let valid = u64::from_le_bytes(bytes[tables_start + 8..tables_start + 16].try_into().unwrap());
            let mut rows_cursor = tables_start + 24;
            let mut module_rows = 0u32;
            let mut rows_ok = true;
            for table_id in 0..64 {
                if valid & (1u64 << table_id) != 0 {
                    let count = match read_u32_le(bytes, rows_cursor) { Ok(v) => v, Err(_) => { rows_ok = false; break; } };
                    if table_id == 0 { module_rows = count; }
                    rows_cursor += 4;
                }
            }
            if rows_ok && module_rows > 0 && rows_cursor.checked_add(2).map_or(false, |v| v <= tables_start + tables_size) {
                let string_width = if heap_sizes & 1 != 0 { 4 } else { 2 };
                let name_index = if string_width == 4 {
                    read_u32_le(bytes, rows_cursor + 2).ok().map(|v| v as usize)
                } else {
                    read_u16_le(bytes, rows_cursor + 2).ok().map(|v| v as usize)
                };
                if let Some(index) = name_index.filter(|v| *v > 0 && *v < strings_size) {
                    if let Some(name) = read_c_string(bytes, strings_start + index, 260) {
                        if !name.is_empty() && name.chars().all(|c| !c.is_control()) { module_name = Some(name); }
                    }
                }
            }
        }
    }
    (if version.is_empty() { None } else { Some(version) }, streams, module_name, dotnet_types)
}

/// Parses PE/COFF headers and section metadata. It does not execute or modify the DLL.
pub fn parse_pe_headers(bytes: &[u8]) -> Result<PeReport, String> {
    if bytes.get(0..2) != Some(b"MZ") { return Err("Missing MZ signature".to_owned()); }
    let pe_offset = read_u32_le(bytes, 0x3c)? as usize;
    let signature_end = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    if bytes.get(pe_offset..signature_end) != Some(b"PE\0\0") {
        return Err("Missing PE signature".to_owned());
    }
    let coff = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    let machine = read_u16_le(bytes, coff)?;
    let section_count = read_u16_le(bytes, coff + 2)?;
    let timestamp = read_u32_le(bytes, coff + 4)?;
    let optional_size = read_u16_le(bytes, coff + 16)? as usize;
    let characteristics = read_u16_le(bytes, coff + 18)?;
    if section_count > 96 { return Err(format!("Unreasonable PE section count: {section_count}")); }
    let optional = coff.checked_add(20).ok_or("PE offset overflow")?;
    let optional_end = optional.checked_add(optional_size).ok_or("PE offset overflow")?;
    let magic = read_u16_le(bytes, optional)?;
    let is_64_bit = match magic { 0x10b => false, 0x20b => true, _ => return Err(format!("Unsupported PE optional header magic: 0x{magic:04x}")) };
    if optional_end > bytes.len() { return Err("PE optional header is truncated".to_owned()); }
    let subsystem = if optional_size >= 70 { Some(read_u16_le(bytes, optional + 68)?) } else { None };
    let number_dirs_offset = if is_64_bit { optional + 108 } else { optional + 92 };
    let directories_offset = if is_64_bit { optional + 112 } else { optional + 96 };
    let directory_count = if number_dirs_offset + 4 <= optional_end { read_u32_le(bytes, number_dirs_offset)? } else { 0 };
    let clr_runtime_present = if directory_count > 14 && directories_offset + 15 * 8 <= optional_end {
        let clr_rva = read_u32_le(bytes, directories_offset + 14 * 8)?;
        let clr_size = read_u32_le(bytes, directories_offset + 14 * 8 + 4)?;
        clr_rva != 0 && clr_size != 0
    } else { false };

    let section_table = optional_end;
    let mut sections = Vec::with_capacity(section_count as usize);
    let mut warnings = Vec::new();
    for index in 0..section_count as usize {
        let offset = section_table.checked_add(index.checked_mul(40).ok_or("Section offset overflow")?)
            .ok_or("Section offset overflow")?;
        let header = bytes.get(offset..offset + 40).ok_or("PE section table is truncated")?;
        let name_end = header[..8].iter().position(|b| *b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
        let virtual_size = read_u32_le(bytes, offset + 8)?;
        let virtual_address = read_u32_le(bytes, offset + 12)?;
        let raw_size = read_u32_le(bytes, offset + 16)?;
        let raw_pointer = read_u32_le(bytes, offset + 20)? as usize;
        let section_characteristics = read_u32_le(bytes, offset + 36)?;
        if raw_size > 0 && raw_pointer.checked_add(raw_size as usize).map_or(true, |end| end > bytes.len()) {
            warnings.push(format!("Section {name} raw data extends beyond available file bytes"));
        }
        sections.push(PeSection { name, virtual_size, virtual_address, raw_size, raw_pointer: raw_pointer as u32, characteristics: section_characteristics });
    }
    let machine_name = match machine {
        0x014c => "x86", 0x8664 => "x86_64", 0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64", 0x0200 => "IA64", _ => "Unknown",
    }.to_owned();

    let data_directory = |index: usize| -> Option<(u32, u32)> {
        if index >= directory_count as usize { return None; }
        let offset = directories_offset.checked_add(index.checked_mul(8)?)?;
        if offset.checked_add(8)? > optional_end { return None; }
        Some((read_u32_le(bytes, offset).ok()?, read_u32_le(bytes, offset + 4).ok()?))
    };
    let mut imports = Vec::new();
    if let Some((import_rva, import_size)) = data_directory(1) {
        if import_rva != 0 && import_size != 0 {
            if let Some(mut offset) = pe_rva_to_offset(import_rva, &sections, bytes.len()) {
                for _ in 0..4096 {
                    let descriptor = match bytes.get(offset..offset.saturating_add(20)) { Some(v) => v, None => break };
                    let original_thunk = u32::from_le_bytes(descriptor[0..4].try_into().unwrap());
                    let name_rva = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
                    let first_thunk = u32::from_le_bytes(descriptor[16..20].try_into().unwrap());
                    if original_thunk == 0 && name_rva == 0 && first_thunk == 0 { break; }
                    if let Some(name_offset) = pe_rva_to_offset(name_rva, &sections, bytes.len()) {
                        if let Some(library) = read_c_string(bytes, name_offset, 512) {
                            let thunk_rva = if original_thunk != 0 { original_thunk } else { first_thunk };
                            let mut functions = Vec::new();
                            if let Some(mut thunk_offset) = pe_rva_to_offset(thunk_rva, &sections, bytes.len()) {
                                let width = if is_64_bit { 8 } else { 4 };
                                for _ in 0..4096 {
                                    let value = if width == 8 {
                                        match bytes.get(thunk_offset..thunk_offset.saturating_add(8)) { Some(v) => u64::from_le_bytes(v.try_into().unwrap()), None => break }
                                    } else {
                                        match bytes.get(thunk_offset..thunk_offset.saturating_add(4)) { Some(v) => u32::from_le_bytes(v.try_into().unwrap()) as u64, None => break }
                                    };
                                    if value == 0 { break; }
                                    let ordinal_flag = if is_64_bit { 1u64 << 63 } else { 1u64 << 31 };
                                    if value & ordinal_flag != 0 {
                                        functions.push(format!("ordinal:{}", value & 0xffff));
                                    } else if let Some(hint_name) = pe_rva_to_offset(value as u32, &sections, bytes.len()) {
                                        if let Some(function) = read_c_string(bytes, hint_name.saturating_add(2), 512) {
                                            functions.push(function);
                                        }
                                    }
                                    thunk_offset = match thunk_offset.checked_add(width) { Some(v) => v, None => break };
                                }
                            }
                            imports.push(PeImport { library, functions });
                        }
                    }
                    offset = match offset.checked_add(20) { Some(v) => v, None => break };
                }
            } else { warnings.push("Import directory RVA cannot be mapped to file data".to_owned()); }
        }
    }

    let mut exports = Vec::new();
    if let Some((export_rva, export_size)) = data_directory(0) {
        if export_rva != 0 && export_size >= 40 {
            if let Some(offset) = pe_rva_to_offset(export_rva, &sections, bytes.len()) {
                if let Some(directory) = bytes.get(offset..offset.saturating_add(40)) {
                    let name_count = u32::from_le_bytes(directory[24..28].try_into().unwrap()).min(8192);
                    let names_rva = u32::from_le_bytes(directory[32..36].try_into().unwrap());
                    if let Some(mut names_offset) = pe_rva_to_offset(names_rva, &sections, bytes.len()) {
                        for _ in 0..name_count {
                            let name_rva = match bytes.get(names_offset..names_offset.saturating_add(4)) {
                                Some(v) => u32::from_le_bytes(v.try_into().unwrap()), None => break
                            };
                            if let Some(name_offset) = pe_rva_to_offset(name_rva, &sections, bytes.len()) {
                                if let Some(name) = read_c_string(bytes, name_offset, 512) { exports.push(name); }
                            }
                            names_offset = match names_offset.checked_add(4) { Some(v) => v, None => break };
                        }
                    }
                }
            } else { warnings.push("Export directory RVA cannot be mapped to file data".to_owned()); }
        }
    }

    let clr_directory_rva = data_directory(14).filter(|(rva, size)| *rva != 0 && *size >= 16).map(|(rva, _)| rva);
    let (dotnet_metadata_version, dotnet_metadata_streams, dotnet_module_name, dotnet_types) =
        inspect_dotnet_metadata(bytes, &sections, clr_directory_rva);

    Ok(PeReport {
        machine, machine_name, is_64_bit, section_count, timestamp, characteristics,
        is_dll: characteristics & 0x2000 != 0, subsystem, clr_runtime_present,
        dotnet_metadata_version, dotnet_metadata_streams, dotnet_module_name, dotnet_types,
        imports, exports, sections, warnings,
    })
}



#[derive(Debug, Clone, Serialize)]
pub struct ClassEntryReport {
    pub entry_name: String,
    pub structure: Option<ClassStructureReport>,
    pub error: Option<String>,
}

/// Parses CLASS metadata from a ZIP/JAR without extracting or executing entries.
pub fn inspect_archive_classes<R: Read + Seek>(reader: R) -> Result<Vec<ClassEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut results = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 8 * 1024 * 1024 {
            results.push(ClassEntryReport { entry_name, structure: None, error: Some("CLASS exceeds 8 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS inspection exceeds 512 MiB total read limit".to_owned());
        }
        match inspect_class_structure(&bytes) {
            Ok(structure) => results.push(ClassEntryReport { entry_name, structure: Some(structure), error: None }),
            Err(error) => results.push(ClassEntryReport { entry_name, structure: None, error: Some(error) }),
        }
    }
    Ok(results)
}

#[derive(Debug, Clone, Serialize)]
pub struct DllEntryReport {
    pub entry_name: String,
    pub pe: Option<PeReport>,
    pub error: Option<String>,
}

/// Finds DLLs embedded in ZIP/JAR files and inspects PE headers only.
pub fn inspect_archive_dlls<R: Read + Seek>(reader: R) -> Result<Vec<DllEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut reports = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".dll") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 256 * 1024 * 1024 {
            reports.push(DllEntryReport { entry_name, pe: None, error: Some("DLL exceeds 256 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        entry.take(256 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("DLL read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("DLL inspection exceeds 512 MiB total read limit".to_owned());
        }
        match parse_pe_headers(&bytes) {
            Ok(pe) => reports.push(DllEntryReport { entry_name, pe: Some(pe), error: None }),
            Err(error) => reports.push(DllEntryReport { entry_name, pe: None, error: Some(error) }),
        }
    }
    Ok(reports)
}


#[derive(Debug, Clone, Serialize)]
pub struct JarManifest {
    pub main_attributes: std::collections::BTreeMap<String, String>,
}

/// Parses the main section of a JAR manifest, including continuation lines.
/// Attribute names are normalized to lowercase; values are kept as text.
pub fn parse_jar_manifest(text: &str) -> JarManifest {
    let mut attributes: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut previous_key: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() { break; }
        if line.starts_with(' ') {
            if let Some(key) = previous_key.as_ref() {
                if let Some(value) = attributes.get_mut(key) {
                    value.push_str(&line[1..]);
                }
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let normalized = key.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                let value = value.strip_prefix(' ').unwrap_or(value).to_owned();
                attributes.insert(normalized.clone(), value);
                previous_key = Some(normalized);
            } else {
                previous_key = None;
            }
        } else {
            previous_key = None;
        }
    }
    JarManifest { main_attributes: attributes }
}




#[derive(Debug, Clone, Serialize)]
pub struct ClassArchiveSummary {
    pub classes_total: usize,
    pub classes_parsed: usize,
    pub classes_with_errors: usize,
    pub methods_declared: usize,
    pub fields_declared: usize,
    pub symbolic_method_references: usize,
    pub class_major_versions: std::collections::BTreeMap<String, usize>,
    pub class_names_sample: Vec<String>,
    pub limitations: Vec<String>,
}

/// Streams CLASS entries and retains only aggregate statistics plus a small name sample.
/// This avoids holding every parsed class structure in memory on mobile devices.
pub fn inspect_archive_class_summary<R: Read + Seek>(reader: R) -> Result<ClassArchiveSummary, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut summary = ClassArchiveSummary {
        classes_total: 0,
        classes_parsed: 0,
        classes_with_errors: 0,
        methods_declared: 0,
        fields_declared: 0,
        symbolic_method_references: 0,
        class_major_versions: std::collections::BTreeMap::new(),
        class_names_sample: Vec::new(),
        limitations: vec![
            "Статический анализ метаданных CLASS; байткод не исполняется.".to_owned(),
            "Символические ссылки не являются доказательством фактического вызова.".to_owned(),
            "DEX учитывается отдельно и здесь не разбирается.".to_owned(),
        ],
    };
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") { continue; }
        summary.classes_total += 1;
        if entry.size() > 8 * 1024 * 1024 {
            summary.classes_with_errors += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS inspection exceeds 512 MiB total read limit".to_owned());
        }
        match inspect_class_structure(&bytes) {
            Ok(structure) => {
                summary.classes_parsed += 1;
                summary.methods_declared += structure.methods_count as usize;
                summary.fields_declared += structure.fields_count as usize;
                summary.symbolic_method_references += structure.method_references.len();
                *summary.class_major_versions.entry(structure.major_version.to_string()).or_insert(0) += 1;
                if summary.class_names_sample.len() < 200 {
                    summary.class_names_sample.push(structure.class_name);
                }
            }
            Err(_) => summary.classes_with_errors += 1,
        }
    }
    Ok(summary)
}


/// Reads a bounded UTF-8 text file through the Rust core.
pub fn read_text_file_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("File metadata: {e}"))?;
    if !metadata.is_file() {
        return Err("Selected path is not a regular file".to_owned());
    }
    if metadata.len() > max_bytes {
        return Err(format!("Text file exceeds the {} byte limit", max_bytes));
    }
    let bytes = fs::read(path).map_err(|e| format!("Text file read: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("Text file exceeds the {} byte limit", max_bytes));
    }
    String::from_utf8(bytes).map_err(|e| format!("Text file is not valid UTF-8: {e}"))
}

#[cfg(test)]
mod bounded_text_file_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reads_utf8_text_within_limit() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all("class Example {}".as_bytes()).unwrap();
        assert_eq!(
            read_text_file_bounded(file.path(), 64).unwrap(),
            "class Example {}"
        );
    }

    #[test]
    fn rejects_text_file_over_limit() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"12345").unwrap();
        assert!(read_text_file_bounded(file.path(), 4).unwrap_err().contains("limit"));
    }
}

// Android JNI smoke-test entry point. Keep the native ABI narrow and stable;
// archive analysis functions are exposed incrementally after the bridge is verified.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeVersion(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
) -> jni::sys::jstring {
    match env.new_string("BEBEBE X Rust Core 0.1.0") {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeInspectArchive(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&archive_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let file = File::open(path).map_err(|error| error.to_string())?;
            let report = inspect_archive(file)?;
            serde_json::to_string(&report).map_err(|error| error.to_string())
        });
    let output = result.unwrap_or_else(|error| {
        serde_json::json!({ "error": error }).to_string()
    });
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}



/// Reads a bounded UTF-8 source/report file without routing file IO through Kotlin.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeReadTextFile(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    file_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&file_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| read_text_file_bounded(Path::new(&path), 8 * 1024 * 1024));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_READ_ERROR] {error}"));
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


/// Formats the bounded PE/.NET report for the Android UI.
pub fn summarize_dll_report(raw_json: &str, file_name: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| format!("Invalid DLL report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) { return Err(error.to_owned()); }
    let string = |key: &str, fallback: &str| report.get(key).and_then(|v| v.as_str()).filter(|v| !v.is_empty()).map(str::to_owned).unwrap_or_else(|| fallback.to_owned());
    let count = |key: &str| report.get(key).and_then(|v| v.as_array()).map_or(0, |v| v.len());
    let clr = report.get("clr_runtime_present").and_then(|v| v.as_bool()).unwrap_or(false);
    let streams = report.get("dotnet_metadata_streams").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "))
        .filter(|s| !s.is_empty()).unwrap_or_else(|| "не найдены".to_owned());
    let types = report.get("dotnet_types").and_then(|v| v.as_array());
    let mut rendered_types = Vec::new();
    if let Some(items) = types {
        for item in items.iter().take(12) {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() { continue; }
            let ns = item.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            let full_name = if ns.is_empty() { name.to_owned() } else { format!("{ns}.{name}") };
            let mut rendered_methods = Vec::new();
            if let Some(methods) = item.get("methods").and_then(|v| v.as_array()) {
                for (i, method) in methods.iter().take(8).enumerate() {
                    let mut line = method.as_str().unwrap_or("").to_owned();
                    if let Some(size) = item.get("method_il_sizes").and_then(|v| v.get(i)).and_then(|v| v.as_u64()) {
                        line.push_str(&format!(" [IL: {size} байт]"));
                    }
                    if let Some(prefix) = item.get("method_il_prefixes").and_then(|v| v.get(i)).and_then(|v| v.as_str()).filter(|v| !v.is_empty()) {
                        line.push_str(&format!(" {{bytes: {prefix}}}"));
                    }
                    if let Some(decoded) = item.get("method_il_instructions").and_then(|v| v.get(i)).and_then(|v| v.as_array()) {
                        let decoded = decoded.iter().take(6).filter_map(|v| v.as_str()).collect::<Vec<_>>().join(" | ");
                        if !decoded.is_empty() { line.push_str(&format!(" {{IL: {decoded}}}")); }
                    }
                    rendered_methods.push(line);
                }
            }
            rendered_types.push(format!("• {full_name}{}", if rendered_methods.is_empty() { String::new() } else { format!(" — {}", rendered_methods.join(", ")) }));
        }
    }
    let types_text = if rendered_types.is_empty() { "Имена типов/методов не извлечены".to_owned() } else { rendered_types.join("\n") };
    Ok(format!(
        "PE / DLL АНАЛИЗ · RUST\n\nФайл: {file_name}\nАрхитектура: {}\nCLR/.NET runtime: {}\nИмя .NET-модуля: {}\nВерсия .NET metadata: {}\nПотоки metadata: {streams}\n.NET-типы: {}\n{types_text}\nСекции: {}\nБиблиотеки/импорты: {}\nЭкспорты: {}\n\nЭто статический анализ PE/.NET metadata. IL — ограниченный разбор поддерживаемых инструкций; неизвестные опкоды пропускаются. Это не исходный C#.",
        string("machine_name", "не определена"),
        if clr { "обнаружен" } else { "не обнаружен" },
        string("dotnet_module_name", "не найдено"), string("dotnet_metadata_version", "не найдена"),
        types.map_or(0, |v| v.len()), count("sections"), count("imports"), count("exports")
    ))
}

#[cfg(test)]
mod dll_summary_tests {
    use super::summarize_dll_report;
    #[test]
    fn formats_dotnet_method_details() {
        let json = r##"{"machine_name":"x86_64","clr_runtime_present":true,"dotnet_types":[{"namespace":"Demo","name":"Worker","methods":["Run"],"method_il_sizes":[12],"method_il_prefixes":["2A"],"method_il_instructions":[["ret"]]}],"sections":[{}]}"##;
        let output = summarize_dll_report(json, "Demo.dll").unwrap();
        assert!(output.contains("Demo.Worker — Run [IL: 12 байт] {bytes: 2A} {IL: ret}"));
        assert!(output.contains("Секции: 1"));
    }
    #[test]
    fn returns_structured_report_errors() {
        assert_eq!(summarize_dll_report(r#"{"error":"bad PE"}"#, "x.dll").unwrap_err(), "bad PE");
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDllReport(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, file_name: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let raw = env.get_string(&raw_json).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let name = env.get_string(&file_name).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        summarize_dll_report(&raw, &name)
    })();
    let output = result.unwrap_or_else(|e| format!("[BEBEBE_RUST_SUMMARY_ERROR] {e}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}



/// Formats resource ZIP export statistics for the Android UI.
pub fn summarize_resource_export(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid resource export report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) { return Err(error.to_owned()); }
    let files = report.get("files").and_then(|v| v.as_u64()).ok_or("Missing resource file count")?;
    let bytes = report.get("bytes").and_then(|v| v.as_u64()).ok_or("Missing resource byte count")?;
    Ok(format!(
        "ЭКСПОРТ РЕСУРСОВ ЗАВЕРШЁН · RUST CORE\n\nФайлов: {files}\nОбъём исходных данных: {} КБ\nZIP сохранён. Исполняемые файлы не включались.",
        bytes / 1024
    ))
}

#[cfg(test)]
mod resource_export_summary_tests {
    use super::summarize_resource_export;
    #[test]
    fn formats_export_counts() {
        let output = summarize_resource_export(r#"{"files":3,"bytes":4096}"#).unwrap();
        assert!(output.contains("Файлов: 3"));
        assert!(output.contains("Объём исходных данных: 4 КБ"));
    }
    #[test]
    fn rejects_error_and_incomplete_reports() {
        assert!(summarize_resource_export(r#"{"error":"zip failed"}"#).is_err());
        assert!(summarize_resource_export(r#"{"files":3}"#).is_err());
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeResourceExport(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let raw = env.get_string(&raw_json).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        summarize_resource_export(&raw)
    })();
    let output = result.unwrap_or_else(|e| format!("[BEBEBE_RUST_SUMMARY_ERROR] {e}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


/// Inspects a standalone Windows PE/DLL file without loading or executing it.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeInspectDll(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    dll_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let path = env.get_string(&dll_path)
            .map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let metadata = fs::metadata(&path).map_err(|e| format!("DLL file metadata: {e}"))?;
        const MAX_DLL_BYTES: u64 = 256 * 1024 * 1024;
        if !metadata.is_file() { return Err("Selected path is not a regular file".to_owned()); }
        if metadata.len() > MAX_DLL_BYTES {
            return Err(format!("DLL exceeds the 256 MiB inspection limit ({})", metadata.len()));
        }
        let bytes = fs::read(&path).map_err(|e| format!("DLL read failed: {e}"))?;
        let report = parse_pe_headers(&bytes)?;
        serde_json::to_string(&report).map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Extracts allowlisted non-executable resources through the Rust core.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeExtractArchive(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString, output_dir: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&archive_path).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&output_dir).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|d.and_then(|d|File::open(a).map_err(|e|e.to_string())
        .and_then(|file|extract_archive_all(file,Path::new(&d)))))
        .map(|files|serde_json::json!({"files":files}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeExtractResources(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
    output_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let archive_path = env.get_string(&archive_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let output_path = env.get_string(&output_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let count = extract_resources(File::open(archive_path).map_err(|e| e.to_string())?, Path::new(&output_path))?;
        serde_json::to_string(&serde_json::json!({ "extracted_files": count }))
            .map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

/// Creates the allowlisted resource ZIP on the Rust side.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateResourceZip(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    source_path: jni::objects::JString,
    output_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let source = env.get_string(&source_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let output = env.get_string(&output_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let (files, bytes) = create_resource_zip(Path::new(&source), Path::new(&output))?;
        serde_json::to_string(&serde_json::json!({ "files": files, "bytes": bytes }))
            .map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


/// Runs the bounded Rust module catalog inventory and writes CSV/HTML/TXT reports.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeModuleInventory(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&root_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| analyze_module_inventory(Path::new(&path)))
        .and_then(|summary| serde_json::to_string(&serde_json::json!({
            "json_scanned": summary.json_scanned,
            "java_scanned": summary.java_scanned,
            "catalog_items": summary.catalog_items,
            "matched_by_path": summary.matched_by_path,
            "matched_by_text_only": summary.matched_by_text_only,
            "no_evidence": summary.no_evidence,
            "premium_count": summary.premium_count,
            "hidden_count": summary.hidden_count
        })).map_err(|e| e.to_string()));
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


pub fn write_combined_protection_report(root:&Path,report:&ProtectionScanReport,graph:&ClassGraphSummary)->Result<(),String>{
    let mut summary=format!(
        "СТАТИЧЕСКИЙ АНАЛИЗ ЗАЩИТЫ · RUST CORE\n\nCLASS разобрано: {}\nОшибок разбора: {}\nМетодов: {}\nПрямых вызовов: {}\nВнутренних связей методов: {}\nВнешних/неразрешённых ссылок: {}\nКандидатов точек входа по имени: {}\nИндекс методов ограничен 200 000: {}\n\nИНДИКАТОРЫ (эвристика по строкам constant pool)\n",
        report.classes_scanned,report.classes_with_parse_errors,graph.methods,graph.invocation_sites,
        graph.internal_method_links,graph.unresolved_method_links,graph.entry_point_candidates,graph.method_index_truncated
    );
    for indicator in &report.indicators{
        summary.push_str(&format!("{}: {} классов\n",indicator.category,indicator.matching_classes));
        if !indicator.matched_strings.is_empty(){summary.push_str(&format!("  Строки: {}\n",indicator.matched_strings.join(", ")));}
    }
    summary.push_str(&format!(
        "\nJVM CONTROL-FLOW COVERAGE (ограниченный структурный анализ)\nМетодов с Code: {}\nМетодов с неполным CFG: {}\nБазовых блоков: {}\nВетвлений: {} (условных: {})\nSwitch: {}\nНекорректных целей ветвления: {}\nЗаписей exception table: {} (валидных обработчиков: {})\nНекорректных диапазонов исключений: {}\nКонсервативных exception edges: {}\n",
        graph.methods_with_code, graph.methods_with_incomplete_cfg, graph.total_basic_blocks,
        graph.total_branches, graph.total_conditional_branches, graph.total_switches,
        graph.invalid_branch_targets, graph.total_exception_handlers, graph.valid_exception_handlers,
        graph.invalid_exception_ranges, graph.total_exception_edges
    ));
    summary.push_str(&format!(
        "\nJVM STACK-HEIGHT CHECK (ограниченный анализ потока управления)\nМетодов с полным анализом поддерживаемого подмножества: {}\nОбнаружено underflow: {}\nМаксимальная наблюдавшаяся высота: {}\n",
        graph.methods_with_complete_stack_analysis, graph.total_stack_underflows, graph.max_observed_stack_height
    ));
    summary.push_str("\nAPI-СЕМЕЙСТВА (прямые инструкции вызова)\n");
    for (family,count) in &graph.api_families{summary.push_str(&format!("{family}: {count}\n"));}
    summary.push_str("\nСозданы отчёты: asm_analysis.csv, protection_method_map.txt, protection_class_map.txt, protection_api_map.txt, protection_entry_points.txt, protection_coverage_report.txt.\n\nОграничения: статический анализ не доказывает достижимость или выполнение; рефлексия, bootstrap handles, динамическая генерация, DEX и native-код не анализируются полностью.\n");
    for limitation in &report.limitations{summary.push_str(&format!("\n• {limitation}"));}
    fs::write(root.join("protection_analysis_report.txt"),summary).map_err(|e|e.to_string())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeProtectionDirectory(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&root_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let root=Path::new(&path);
            let report=scan_class_directory_protection(root)?;
            let graph=analyze_class_directory_graph(root)?;
            write_combined_protection_report(root,&report,&graph)?;
            serde_json::to_string(&serde_json::json!({
                "classes_scanned":report.classes_scanned,
                "classes_with_parse_errors":report.classes_with_parse_errors,
                "indicators":report.indicators,
                "limitations":report.limitations,
                "graph":graph,
                "report_file":"protection_analysis_report.txt"
            })).map_err(|e|e.to_string())
        });
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}



#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSentinelClassBytes(
    env: jni::JNIEnv, _receiver: jni::objects::JObject
) -> jni::sys::jbyteArray {
    let bytes=minimal_sentinel_class_bytes();
    match env.byte_array_from_slice(&bytes){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeReadClassBytes(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, path: jni::objects::JString
) -> jni::sys::jbyteArray {
    let result=env.get_string(&path).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|read_class_bytes_bounded(Path::new(&p)));
    match result {
        Ok(bytes)=>match env.byte_array_from_slice(&bytes){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()},
        Err(_)=>std::ptr::null_mut(),
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeClassName(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, input: jni::objects::JByteArray
) -> jni::sys::jstring {
    let result=env.convert_byte_array(input).map_err(|e|e.to_string())
        .and_then(|bytes|inspect_class_structure(&bytes).map(|v|v.class_name));
    let out=result.unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCopyDecompilerFallback(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, relative: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&relative).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|copy_decompiler_fallback(Path::new(&a),&b)))
        .unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(result){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeWriteDecompilerJava(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, engine: jni::objects::JString,
    class_name: jni::objects::JString, source: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&engine).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&class_name).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let s=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|d.and_then(|d|s.and_then(|s|write_decompiler_java(Path::new(&a),&b,&d,&s)))))
        .unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(result){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateClassIndexJar(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    source: jni::objects::JString, output: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&output).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|create_class_index_jar(Path::new(&a),Path::new(&b))))
        .map(|(files,bytes)|serde_json::json!({"files":files,"bytes":bytes}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateDirectoryZip(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    source: jni::objects::JString, output: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&output).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|create_directory_zip(Path::new(&a),Path::new(&b)))).map(|(files,bytes)|serde_json::json!({"files":files,"bytes":bytes}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateRecoveredProject(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|create_recovered_project(Path::new(&p)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeDirectory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&root).map(|v| v.to_string_lossy().into_owned()).map_err(|e| e.to_string())
        .and_then(|p| analyze_directory_reports(Path::new(&p)))
        .and_then(|v| serde_json::to_string(&v).map_err(|e| e.to_string()));
    let out = result.unwrap_or_else(|e| serde_json::json!({"error":e}).to_string());
    match env.new_string(out) { Ok(v)=>v.into_raw(), Err(_)=>std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCompareDirectories(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    first: jni::objects::JString, second: jni::objects::JString, report_dir: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&first).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&second).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&report_dir).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|d.and_then(|d|compare_directories(Path::new(&a),Path::new(&b),Path::new(&d)))))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCompareDecompilerOutputs(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|compare_decompiler_outputs(Path::new(&p)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeListFiles(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, extension: jni::objects::JString
) -> jni::sys::jstring {
    let r=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let e=env.get_string(&extension).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=r.and_then(|r|e.and_then(|e|list_directory_files(Path::new(&r),&e)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSearchDirectory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, query: jni::objects::JString
) -> jni::sys::jstring {
    let r=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let q=env.get_string(&query).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=r.and_then(|r|q.and_then(|q|search_directory_text(Path::new(&r),&q)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

/// Produces a compact Rust-side JVM structure and protection summary for Android.
/// The report deliberately avoids returning full constant pools or bytecode.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeArchive(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&archive_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let class_summary = inspect_archive_class_summary(File::open(&path).map_err(|e| e.to_string())?)?;
            let protection = scan_archive_protection(File::open(&path).map_err(|e| e.to_string())?)?;
            let dll_reports = inspect_archive_dlls(File::open(&path).map_err(|e| e.to_string())?)?;
            let mut manifest_value = serde_json::Value::Null;
            {
                let mut archive = zip::ZipArchive::new(File::open(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("ZIP open failed: {e}"))?;
                for index in 0..archive.len() {
                    let mut entry = archive.by_index(index).map_err(|e| e.to_string())?;
                    if !entry.is_dir() && entry.name().eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
                        if entry.size() <= 1024 * 1024 {
                            let mut text = String::new();
                            entry.take(1024 * 1024 + 1).read_to_string(&mut text)
                                .map_err(|e| format!("Manifest read failed: {e}"))?;
                            manifest_value = serde_json::to_value(parse_jar_manifest(&text))
                                .map_err(|e| e.to_string())?;
                        } else {
                            manifest_value = serde_json::json!({"error":"Manifest exceeds 1 MiB limit"});
                        }
                        break;
                    }
                }
            }
            let mut report = serde_json::to_value(class_summary).map_err(|e| e.to_string())?;
            if let Some(object) = report.as_object_mut() {
                object.insert("protection_scan".to_owned(), serde_json::to_value(protection).map_err(|e| e.to_string())?);
                object.insert("protection_scan_limitation".to_owned(), serde_json::json!("Индикаторы эвристические и не доказывают наличие или отсутствие защиты."));
                object.insert("embedded_dlls".to_owned(), serde_json::to_value(dll_reports).map_err(|e| e.to_string())?);
                object.insert("jar_manifest".to_owned(), manifest_value);
            }
            serde_json::to_string(&report).map_err(|e| e.to_string())
        });
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


/// Formats a bounded summary of files extracted by the Rust resource extractor.
pub fn summarize_resource_extraction(root: &Path, source_name: &str, extracted: u64) -> Result<String, String> {
    if extracted == 0 { return Err("No supported resources were extracted".to_owned()); }
    let mut pending = vec![root.to_path_buf()];
    let mut total_bytes = 0u64;
    let mut visited = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).map_err(|e| format!("Read resource directory: {e}"))? {
            visited += 1;
            if visited > 100_000 { return Err("Resource tree exceeds 100000 entries".to_owned()); }
            let entry = entry.map_err(|e| format!("Read resource entry: {e}"))?;
            let kind = entry.file_type().map_err(|e| format!("Inspect resource entry: {e}"))?;
            if kind.is_symlink() { continue; }
            if kind.is_dir() { pending.push(entry.path()); }
            else if kind.is_file() { total_bytes = total_bytes.saturating_add(entry.metadata().map_err(|e| e.to_string())?.len()); }
        }
    }
    Ok(format!("ИЗВЛЕЧЕНИЕ РЕСУРСОВ ЗАВЕРШЕНО · RUST CORE\n\nИсточник: {source_name}\nИзвлечено файлов данных: {extracted}\nОбъём: {} КБ\n\nRust использовал allowlist обычных ресурсов и проверку путей назначения.\nCLASS, DEX, JAR, APK, DLL, SO и другие исполняемые файлы не экспортируются.\nЗащита, лицензирование и проверки целостности не обходятся.", total_bytes / 1024))
}
/// Validates the structured result from Rust archive extraction and returns its file count.
pub fn validate_archive_extraction_result(raw_json: &str) -> Result<usize, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid archive extraction report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) { return Err(error.to_owned()); }
    let files = report.get("files").and_then(|value| value.as_u64())
        .ok_or("Missing archive extraction file count")?;
    let files = usize::try_from(files).map_err(|_| "Archive extraction file count is out of range")?;
    if files == 0 { return Err("В выбранном файле не найдено записей ZIP. Проверь, что выбран исходный .jar/.apk/.zip.".to_owned()); }
    Ok(files)
}

#[cfg(test)]
mod archive_extraction_result_tests {
    use super::validate_archive_extraction_result;
    #[test] fn accepts_positive_file_count() { assert_eq!(validate_archive_extraction_result(r#"{"files":12}"#).unwrap(), 12); }
    #[test] fn rejects_errors_missing_counts_and_empty_archives() {
        assert!(validate_archive_extraction_result(r#"{"error":"bad zip"}"#).is_err());
        assert!(validate_archive_extraction_result(r#"{"files":0}"#).is_err());
        assert!(validate_archive_extraction_result(r#"{"files":"12"}"#).is_err());
        assert!(validate_archive_extraction_result("no json").is_err());
    }
}
/// Validates the structured result from Rust resource extraction and returns its file count.
pub fn validate_resource_extraction_result(raw_json: &str) -> Result<usize, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid resource extraction report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("extracted_files").and_then(|value| value.as_u64())
        .ok_or("Missing resource extraction file count")?;
    let files = usize::try_from(files).map_err(|_| "Resource extraction file count is out of range")?;
    if files == 0 {
        return Err("Не найдено поддерживаемых файлов ресурсов (изображений, JSON, XML, конфигов, шрифтов или аудио).".to_owned());
    }
    Ok(files)
}

#[cfg(test)]
mod resource_extraction_result_validation_tests {
    use super::validate_resource_extraction_result;

    #[test]
    fn accepts_positive_resource_file_count() {
        assert_eq!(validate_resource_extraction_result(r#"{"extracted_files":7}"#).unwrap(), 7);
    }

    #[test]
    fn rejects_errors_missing_counts_and_empty_results() {
        assert!(validate_resource_extraction_result(r#"{"error":"bad archive"}"#).is_err());
        assert!(validate_resource_extraction_result(r#"{"extracted_files":0}"#).is_err());
        assert!(validate_resource_extraction_result(r#"{"extracted_files":"7"}"#).is_err());
        assert!(validate_resource_extraction_result("not json").is_err());
    }
}

/// Validates and formats the decompiler-output comparison statistics.
pub fn summarize_decompiler_comparison(raw_json: &str) -> Result<(usize, usize), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid decompiler comparison result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let count = |key: &str| -> Result<usize, String> {
        let value = report.get(key).and_then(|value| value.as_u64())
            .ok_or_else(|| format!("Missing or invalid decompiler comparison field: {key}"))?;
        usize::try_from(value).map_err(|_| format!("Decompiler comparison field out of range: {key}"))
    };
    Ok((count("best_count")?, count("comparison_rows")?))
}

#[cfg(test)]
mod decompiler_comparison_summary_tests {
    use super::summarize_decompiler_comparison;

    #[test]
    fn extracts_comparison_counts() {
        assert_eq!(
            summarize_decompiler_comparison(r#"{"best_count":7,"comparison_rows":9,"cfr_java_count":8}"#).unwrap(),
            (7, 9)
        );
    }

    #[test]
    fn rejects_errors_and_invalid_counts() {
        assert!(summarize_decompiler_comparison(r#"{"error":"compare failed"}"#).is_err());
        assert!(summarize_decompiler_comparison(r#"{"best_count":7}"#).is_err());
        assert!(summarize_decompiler_comparison(r#"{"best_count":-1,"comparison_rows":9}"#).is_err());
        assert!(summarize_decompiler_comparison("invalid").is_err());
    }
}

/// Validates the result of building the Procyon CLASS index archive.
pub fn validate_class_index_result(raw_json: &str) -> Result<(usize, u64), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid CLASS index result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("files").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid CLASS index file count")?;
    let bytes = report.get("bytes").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid CLASS index byte count")?;
    Ok((
        usize::try_from(files).map_err(|_| "CLASS index file count out of range")?,
        bytes,
    ))
}

#[cfg(test)]
mod class_index_result_tests {
    use super::validate_class_index_result;

    #[test]
    fn validates_class_index_counts() {
        assert_eq!(
            validate_class_index_result(r#"{"files":12,"bytes":4096}"#).unwrap(),
            (12, 4096)
        );
        assert_eq!(
            validate_class_index_result(r#"{"files":0,"bytes":0}"#).unwrap(),
            (0, 0)
        );
    }

    #[test]
    fn rejects_class_index_errors_and_invalid_fields() {
        assert!(validate_class_index_result(r#"{"error":"index failed"}"#).is_err());
        assert!(validate_class_index_result(r#"{"files":12}"#).is_err());
        assert!(validate_class_index_result(r#"{"files":-1,"bytes":4}"#).is_err());
        assert!(validate_class_index_result("invalid").is_err());
    }
}

/// Validates and extracts the human-readable directory comparison report.
pub fn summarize_directory_comparison(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory comparison result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "Missing directory comparison report".to_owned())
}

#[cfg(test)]
mod directory_comparison_summary_tests {
    use super::summarize_directory_comparison;

    #[test]
    fn extracts_comparison_report() {
        assert_eq!(
            summarize_directory_comparison(r#"{"report":"Добавлено: 2"}"#).unwrap(),
            "Добавлено: 2"
        );
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_directory_comparison(r#"{"error":"compare failed"}"#).is_err());
        assert!(summarize_directory_comparison(r#"{"files":2}"#).is_err());
        assert!(summarize_directory_comparison("invalid").is_err());
    }
}

/// Extracts bounded CLASS graph counters from the protection-analysis response.
pub fn summarize_protection_graph(raw_json: &str, fallback_class_count: usize) -> Result<(usize, usize), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid protection graph result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let Some(graph) = report.get("graph").and_then(serde_json::Value::as_object) else {
        return Ok((0, fallback_class_count));
    };
    let counter = |key: &str, fallback: usize| -> Result<usize, String> {
        match graph.get(key) {
            None | Some(serde_json::Value::Null) => Ok(fallback),
            Some(value) => {
                let number = value.as_u64()
                    .ok_or_else(|| format!("Invalid protection graph counter: {key}"))?;
                usize::try_from(number)
                    .map_err(|_| format!("Protection graph counter out of range: {key}"))
            }
        }
    };
    let parsed = counter("classes_parsed", 0)?;
    let errors = counter("classes_with_errors", fallback_class_count.saturating_sub(parsed))?;
    Ok((parsed, errors))
}

#[cfg(test)]
mod protection_graph_summary_tests {
    use super::summarize_protection_graph;

    #[test]
    fn extracts_graph_counters() {
        assert_eq!(
            summarize_protection_graph(r#"{"graph":{"classes_parsed":8,"classes_with_errors":2}}"#, 10).unwrap(),
            (8, 2)
        );
    }

    #[test]
    fn applies_existing_missing_graph_fallbacks() {
        assert_eq!(summarize_protection_graph(r#"{"graph":{"classes_parsed":3}}"#, 7).unwrap(), (3, 4));
        assert_eq!(summarize_protection_graph(r#"{"report":"no graph"}"#, 7).unwrap(), (0, 7));
    }

    #[test]
    fn rejects_errors_and_malformed_counters() {
        assert!(summarize_protection_graph(r#"{"error":"scan failed"}"#, 7).is_err());
        assert!(summarize_protection_graph(r#"{"graph":{"classes_parsed":-1}}"#, 7).is_err());
        assert!(summarize_protection_graph("invalid", 7).is_err());
    }
}

/// Validates the structured result of the Rust protection-analysis pipeline.
pub fn validate_protection_analysis_result(raw_json: &str) -> Result<(), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid protection analysis result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    report.get("classes_scanned").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid classes_scanned")?;
    report.get("classes_with_parse_errors").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid classes_with_parse_errors")?;
    if !report.get("graph").map(serde_json::Value::is_object).unwrap_or(false) {
        return Err("Missing protection-analysis graph".to_owned());
    }
    if report.get("report_file").and_then(|value| value.as_str())
        != Some("protection_analysis_report.txt") {
        return Err("Missing protection-analysis report file".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod method_hierarchy_resolution_tests {
    use super::method_declared_in_hierarchy;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn resolves_superclass_and_interface_declarations() {
        let hierarchy = HashMap::from([
            ("app/Child".to_owned(), vec!["app/Base".to_owned(), "app/Contract".to_owned()]),
            ("app/Base".to_owned(), vec!["java/lang/Object".to_owned()]),
        ]);
        let methods = HashSet::from([
            "app/Base#inherited()V".to_owned(),
            "app/Contract#execute()V".to_owned(),
        ]);
        assert!(method_declared_in_hierarchy("app/Child", "inherited", "()V", &hierarchy, &methods));
        assert!(method_declared_in_hierarchy("app/Child", "execute", "()V", &hierarchy, &methods));
        assert!(!method_declared_in_hierarchy("app/Child", "missing", "()V", &hierarchy, &methods));
    }

    #[test]
    fn handles_cyclic_or_repeated_hierarchy_entries() {
        let hierarchy = HashMap::from([
            ("A".to_owned(), vec!["B".to_owned()]),
            ("B".to_owned(), vec!["A".to_owned()]),
        ]);
        let methods = HashSet::new();
        assert!(!method_declared_in_hierarchy("A", "run", "()V", &hierarchy, &methods));
    }
}

#[cfg(test)]
mod obfuscated_class_name_tests {
    use super::is_obfuscated_class_name;

    #[test]
    fn checks_declared_simple_name_not_package_or_file_path() {
        assert!(is_obfuscated_class_name("com/example/a"));
        assert!(is_obfuscated_class_name("com/example/Outer$Il"));
        assert!(!is_obfuscated_class_name("com/example/ReadableService"));
        assert!(!is_obfuscated_class_name("a/LongClassName"));
    }

    #[test]
    fn avoids_empty_and_long_names() {
        assert!(!is_obfuscated_class_name(""));
        assert!(!is_obfuscated_class_name("com/example/ServiceManager"));
    }
}

#[cfg(test)]
mod entry_point_candidate_tests {
    use super::is_entry_point_name_candidate;

    #[test]
    fn recognizes_common_launch_and_lifecycle_names() {
        for name in ["main", "premain", "agentmain", "onInitialize", "onEnable", "onDisable", "onCreate"] {
            assert!(is_entry_point_name_candidate(name), "{name}");
        }
    }

    #[test]
    fn excludes_initializers_and_generic_init_name() {
        for name in ["<init>", "<clinit>", "init", "run", "start"] {
            assert!(!is_entry_point_name_candidate(name), "{name}");
        }
    }
}

#[cfg(test)]
mod invocation_family_classification_tests {
    use super::classify_invocation_family;

    #[test]
    fn recognizes_native_loading_only_on_runtime_owners() {
        assert_eq!(classify_invocation_family("java/lang/System", "loadLibrary"), "native loading");
        assert_eq!(classify_invocation_family("java/lang/Runtime", "load"), "native loading");
        assert_eq!(classify_invocation_family("com/example/PluginLoader", "load"), "other");
        assert_eq!(classify_invocation_family("com/example/Assets", "load"), "other");
    }

    #[test]
    fn keeps_other_protection_api_families_classified() {
        assert_eq!(classify_invocation_family("java/lang/ClassLoader", "loadClass"), "dynamic loading");
        assert_eq!(classify_invocation_family("java/lang/reflect/Method", "invoke"), "reflection/dynamic");
        assert_eq!(classify_invocation_family("javax/crypto/Cipher", "getInstance"), "cryptography");
        assert_eq!(classify_invocation_family("java/net/Socket", "connect"), "network");
    }
}

#[cfg(test)]
mod protection_analysis_validation_tests {
    use super::validate_protection_analysis_result;

    #[test]
    fn accepts_complete_protection_result() {
        let raw = r#"{"classes_scanned":12,"classes_with_parse_errors":1,"graph":{},"report_file":"protection_analysis_report.txt"}"#;
        assert!(validate_protection_analysis_result(raw).is_ok());
    }

    #[test]
    fn rejects_errors_and_incomplete_results() {
        assert!(validate_protection_analysis_result(r#"{"error":"scan failed"}"#).is_err());
        assert!(validate_protection_analysis_result(r#"{"classes_scanned":12}"#).is_err());
        assert!(validate_protection_analysis_result("invalid").is_err());
    }
}

/// Validates and formats the recovered-project creation result.
pub fn summarize_recovered_project(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid recovery result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let summary = report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or("Missing recovered-project report")?;
    Ok(format!("{summary}\\n\\nПроект включён в следующий экспорт ZIP."))
}

#[cfg(test)]
mod recovered_project_summary_tests {
    use super::summarize_recovered_project;

    #[test]
    fn formats_recovery_report() {
        let summary = summarize_recovered_project(r#"{"report":"Проект создан"}"#).unwrap();
        assert_eq!(summary, "Проект создан\\n\\nПроект включён в следующий экспорт ZIP.");
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_recovered_project(r#"{"error":"copy failed"}"#).is_err());
        assert!(summarize_recovered_project(r#"{"java_files":3}"#).is_err());
        assert!(summarize_recovered_project("invalid").is_err());
    }
}

/// Formats the bounded directory-search result for the Android UI.
pub fn summarize_directory_search(raw_json: &str, query: &str) -> Result<String, String> {
    let matches: Vec<String> = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory search result: {e}"))?;
    let details = if matches.is_empty() {
        "Совпадений нет.".to_owned()
    } else {
        matches.join("\n")
    };
    Ok(format!("Поиск: {query}\nНайдено: {}\n\n{details}", matches.len()))
}

#[cfg(test)]
mod directory_search_summary_tests {
    use super::summarize_directory_search;

    #[test]
    fn formats_search_matches_and_empty_results() {
        assert_eq!(
            summarize_directory_search(r#"["src/A.java","src/B.java"]"#, "needle").unwrap(),
            "Поиск: needle\nНайдено: 2\n\nsrc/A.java\nsrc/B.java"
        );
        assert_eq!(
            summarize_directory_search("[]", "needle").unwrap(),
            "Поиск: needle\nНайдено: 0\n\nСовпадений нет."
        );
    }

    #[test]
    fn rejects_invalid_search_payloads() {
        assert!(summarize_directory_search(r#"{"error":"search failed"}"#, "x").is_err());
        assert!(summarize_directory_search(r#"[1,"path"]"#, "x").is_err());
        assert!(summarize_directory_search("invalid", "x").is_err());
    }
}

/// Validates and formats the directory analysis response for the Android UI.
pub fn summarize_directory_analysis(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory analysis report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let summary = report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or("Missing directory analysis summary")?;
    Ok(format!("{summary}\\n\\nЗависимости: dependency_report.txt"))
}

#[cfg(test)]
mod directory_analysis_summary_tests {
    use super::summarize_directory_analysis;

    #[test]
    fn returns_rust_directory_report() {
        let summary = summarize_directory_analysis(r#"{"report":"Файлов: 12"}"#).unwrap();
        assert_eq!(summary, "Файлов: 12\\n\\nЗависимости: dependency_report.txt");
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_directory_analysis(r#"{"error":"scan failed"}"#).is_err());
        assert!(summarize_directory_analysis(r#"{"files":12}"#).is_err());
        assert!(summarize_directory_analysis("invalid").is_err());
    }
}

/// Formats the bounded module inventory result in Rust instead of the Android UI layer.
pub fn summarize_module_inventory(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid module inventory report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let count = |key: &str| -> Result<u64, String> {
        report.get(key).and_then(|value| value.as_u64())
            .ok_or_else(|| format!("Missing or invalid module inventory field: {key}"))
    };
    let total = count("catalog_items")?;
    let path_matches = count("matched_by_path")?;
    let text_matches = count("matched_by_text_only")?;
    let no_evidence = count("no_evidence")?;
    let json_scanned = count("json_scanned")?;
    let java_scanned = count("java_scanned")?;
    Ok(format!(
        "СТАТИЧЕСКАЯ ИНВЕНТАРИЗАЦИЯ МОДУЛЕЙ · RUST CORE\\n\\nЗаписей каталога: {total}\\nJSON-файлов просмотрено: {json_scanned}\\nJava-файлов просмотрено: {java_scanned}\\nСовпадений в путях: {path_matches}\\nТекстовых упоминаний: {text_matches}\\nБез статических совпадений: {no_evidence}\\n\\nСозданы module_categories_report.txt, module_inventory.csv и module_inventory.html.\\nСовпадения по именам не доказывают наличие или работоспособность реализации."
    ))
}

#[cfg(test)]
mod module_inventory_summary_tests {
    use super::summarize_module_inventory;

    #[test]
    fn formats_inventory_counts() {
        let raw = r#"{"catalog_items":8,"matched_by_path":3,"matched_by_text_only":2,"no_evidence":3,"json_scanned":14,"java_scanned":5}"#;
        let summary = summarize_module_inventory(raw).unwrap();
        assert!(summary.contains("Записей каталога: 8"));
        assert!(summary.contains("Java-файлов просмотрено: 5"));
    }

    #[test]
    fn rejects_errors_and_missing_fields() {
        assert!(summarize_module_inventory(r#"{"error":"scan failed"}"#).is_err());
        assert!(summarize_module_inventory(r#"{"catalog_items":1}"#).is_err());
        assert!(summarize_module_inventory("invalid").is_err());
    }
}

/// Formats the result returned by the Rust directory ZIP exporter.
pub fn summarize_directory_export(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory export report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("files").and_then(|v| v.as_u64())
        .ok_or("Missing directory export file count")?;
    let bytes = report.get("bytes").and_then(|v| v.as_u64())
        .ok_or("Missing directory export byte count")?;
    Ok(format!(
        "ЭКСПОРТ ЗАВЕРШЁН · RUST CORE\\n\\nФайлов в ZIP: {files}\\nЗаписано данных: {} МБ\\n\\nАрхив сохранён.",
        bytes / 1024 / 1024
    ))
}

#[cfg(test)]
mod resource_extraction_summary_tests {
    use super::summarize_resource_extraction;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};
    #[test]
    fn summarizes_nested_resource_files() {
        let root = std::env::temp_dir().join(format!("bebebe-resource-summary-{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested").join("image.bin"), [0u8; 2048]).unwrap();
        let report = summarize_resource_extraction(&root, "sample.zip", 1).unwrap();
        assert!(report.contains("Источник: sample.zip"));
        assert!(report.contains("Объём: 2 КБ"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rejects_empty_resource_extraction() {
        assert!(summarize_resource_extraction(std::path::Path::new("."), "sample.zip", 0).is_err());
    }
}
#[cfg(test)]
mod directory_export_summary_tests {
    use super::summarize_directory_export;

    #[test]
    fn formats_directory_export_counts() {
        let output = summarize_directory_export(r#"{"files":7,"bytes":3145728}"#).unwrap();
        assert!(output.contains("Файлов в ZIP: 7"));
        assert!(output.contains("Записано данных: 3 МБ"));
    }

    #[test]
    fn rejects_directory_export_errors_and_missing_fields() {
        assert!(summarize_directory_export(r#"{"error":"zip failed"}"#).is_err());
        assert!(summarize_directory_export(r#"{"files":7}"#).is_err());
        assert!(summarize_directory_export("not json").is_err());
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeResourceExtraction(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root: jni::objects::JString,
    source_name: jni::objects::JString,
    extracted: jni::sys::jlong,
) -> jni::sys::jstring {
    let result = env.get_string(&root)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| env.get_string(&source_name)
            .map(|value| value.to_string_lossy().into_owned())
            .map_err(|error| error.to_string())
            .and_then(|name| summarize_resource_extraction(Path::new(&path), &name, extracted.max(0) as u64)));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateArchiveExtraction(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_archive_extraction_result(&raw));
    let output = result.map(|count| count.to_string())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateResourceExtraction(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_resource_extraction_result(&raw));
    let output = result.map(|count| count.to_string())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDecompilerComparison(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_decompiler_comparison(&raw));
    let output = match result {
        Ok((best, rows)) => format!("{best},{rows}"),
        Err(error) => format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"),
    };
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateClassIndexResult(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_class_index_result(&raw));
    let output = result.map(|(files, bytes)| format!("{files},{bytes}"))
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryComparison(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_directory_comparison(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeProtectionGraph(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, fallback_class_count: jni::sys::jint
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|raw| {
            let fallback = usize::try_from(fallback_class_count.max(0))
                .map_err(|_| "Invalid fallback CLASS count".to_owned())?;
            summarize_protection_graph(&raw, fallback)
        });
    let output = result.map(|(parsed, errors)| format!("{parsed},{errors}"))
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_GRAPH_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateProtectionAnalysis(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_protection_analysis_result(&raw));
    let output = result.map(|_| "OK".to_owned())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeRecoveredProject(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_recovered_project(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectorySearch(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, query: jni::objects::JString
) -> jni::sys::jstring {
    let raw = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string());
    let term = env.get_string(&query).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string());
    let result = raw.and_then(|raw| term.and_then(|term| summarize_directory_search(&raw, &term)));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SEARCH_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryAnalysis(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_directory_analysis(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeModuleInventory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_module_inventory(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryExport(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|raw| summarize_directory_export(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
).next().unwrap_or(simple);
    let chars: Vec<char> = simple.chars().collect();
    if chars.is_empty() { return false; }
    chars.len() <= 2
        || (chars.len() <= 4 && chars.iter().all(|ch| "IlO0_123456789".contains(*ch)))
}

/// Static protection indicators over extracted CLASS files. Method-level invocation
/// analysis is performed by analyze_class_directory_graph; this string scan remains heuristic.
pub fn scan_class_directory_protection(root: &Path) -> Result<ProtectionScanReport, String> {
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut class_files = Vec::new();
    collect_files_limited(&root, "class", &mut class_files, 20_000)?;
    let mut report = ProtectionScanReport {
        classes_scanned: 0,
        classes_with_parse_errors: 0,
        indicators: INDICATOR_RULES.iter().map(|(category, _)| ProtectionIndicator {
            category: (*category).to_owned(), matching_classes: 0, matched_strings: Vec::new()
        }).collect(),
        limitations: vec![
            "Protection indicators are heuristic matches against CLASS constant-pool UTF-8 strings; they are not proof that a feature is active.".to_owned(),
            "JVM bytecode analysis records direct calls, bounded control-flow structure and partial stack-height dataflow; it does not prove runtime reachability.".to_owned(),
            "Reflection targets, invokedynamic bootstrap handles, runtime-generated code and indirect dispatch are not fully resolved.".to_owned(),
            "DEX bytecode, native machine code, runtime state and remote components are outside this report.".to_owned(),
            "No matching string or invocation does not prove that a protection feature is absent.".to_owned(),
            "The scan is bounded to 20,000 CLASS files, 8 MiB per file and 512 MiB total input.".to_owned(),
        ],
    };
    let mut total_read = 0u64;
    let mut obfuscated_names = 0usize;
    for file in class_files {
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        if metadata.len() > 8 * 1024 * 1024 { report.classes_with_parse_errors += 1; continue; }
        total_read = total_read.saturating_add(metadata.len());
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            report.limitations.push("Scan stopped at the 512 MiB total input limit.".to_owned());
            break;
        }
        let relative = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let bytes = match fs::read(&file) {
            Ok(value) => value,
            Err(_) => { report.classes_with_parse_errors += 1; continue; }
        };
        let parsed = match inspect_class_strings(&bytes, &relative) {
            Ok(value) => value,
            Err(_) => { report.classes_with_parse_errors += 1; continue; }
        };
        report.classes_scanned += 1;
        let joined = parsed.utf8_constants.join("\\n").to_ascii_lowercase();
        for (indicator, (_, needles)) in report.indicators.iter_mut().zip(INDICATOR_RULES.iter()) {
            let matched: Vec<&str> = needles.iter().copied().filter(|needle| joined.contains(&needle.to_ascii_lowercase())).collect();
            if !matched.is_empty() {
                indicator.matching_classes += 1;
                for needle in matched {
                    if indicator.matched_strings.len() < 12 && !indicator.matched_strings.iter().any(|v| v == needle) {
                        indicator.matched_strings.push((*needle).to_owned());
                    }
                }
            }
        }
        // Use the declared JVM class name, not the archive path: obfuscators
        // may relocate classes or leave misleading filenames behind.
        if is_obfuscated_class_name(&parsed.class_name) {
            obfuscated_names += 1;
        }
    }
    report.indicators.push(ProtectionIndicator {
        category: "obfuscated_class_names".to_owned(),
        matching_classes: obfuscated_names, matched_strings: Vec::new(),
    });
    let mut output = Vec::new();
    write_protection_report(&report, &mut output)?;
    output.extend_from_slice(format!("\nShort/ambiguous CLASS filenames: {}\n", obfuscated_names).as_bytes());
    fs::write(root.join("protection_rust_report.txt"), output).map_err(|e| e.to_string())?;
    Ok(report)
}


/// Bounded, symlink-skipping file inventory used by directory analysis/export.
fn collect_all_files(root: &Path, limit: usize) -> Result<Vec<PathBuf>, String> {
    fn visit(dir: &Path, out: &mut Vec<PathBuf>, limit: usize) -> Result<(), String> {
        if out.len() >= limit { return Ok(()); }
        for item in fs::read_dir(dir).map_err(|e| e.to_string())? {
            if out.len() >= limit { break; }
            let item = item.map_err(|e| e.to_string())?;
            let kind = item.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() { continue; }
            let path = item.path();
            if kind.is_dir() { visit(&path, out, limit)?; }
            else if kind.is_file() { out.push(path); }
        }
        Ok(())
    }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    visit(&root, &mut out, limit)?;
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryAnalysisSummary {
    pub files: usize, pub class_files: usize, pub java_variants: usize,
    pub best_java_files: usize, pub jars: usize, pub xml: usize, pub json: usize,
    pub resources: usize, pub java_methods_estimate: usize, pub java_fields_estimate: usize,
    pub packages: Vec<String>, pub total_bytes: u64, pub report: String,
}

pub fn analyze_directory_reports(root: &Path) -> Result<DirectoryAnalysisSummary, String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let files = collect_all_files(&root, 100_000)?;
    let ext = |p: &Path| p.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    let count = |e: &str| files.iter().filter(|p| ext(p) == e).count();
    let class_files = count("class");
    let java: Vec<PathBuf> = files.iter().filter(|p| ext(p) == "java").cloned().collect();
    let best_root = root.join("decompiled_best");
    let best: Vec<PathBuf> = if best_root.is_dir() {
        collect_all_files(&best_root, 100_000)?.into_iter().filter(|p| ext(p) == "java").collect()
    } else { Vec::new() };
    let java_files = if best_root.is_dir() { &best } else { &java };
    let mut packages = std::collections::BTreeSet::new();
    let mut methods = 0usize;
    let mut fields = 0usize;
    let mut java_bytes = 0u64;
    for path in java_files {
        let meta = match fs::metadata(path) { Ok(v) => v, Err(_) => continue };
        if meta.len() > 5_000_000 { continue; }
        java_bytes=java_bytes.saturating_add(meta.len());
        if java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let source = match fs::read_to_string(path) { Ok(v) => v, Err(_) => continue };
        for line in source.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("package ") {
                if let Some(name) = rest.split(';').next() { packages.insert(name.trim().to_owned()); }
            }
            if t.contains('(') && t.contains(')') && t.contains('{') && !t.starts_with("//") && !t.starts_with('*') { methods += 1; }
            if t.ends_with(';') && !t.contains('(') && !t.starts_with("import ") && !t.starts_with("package ") { fields += 1; }
        }
    }
    let jars = count("jar");
    let xml = count("xml");
    let json = count("json");
    let resource_exts = ["png","jpg","jpeg","webp","gif","bmp","webm","mp3","ogg","wav","ttf","otf","properties","txt","html","css","smali","dex","so","arsc"];
    let resources = files.iter().filter(|p| resource_exts.contains(&ext(p).as_str())).count();
    let total_bytes = files.iter().filter_map(|p| fs::metadata(p).ok().map(|m| m.len())).fold(0u64,u64::saturating_add);
    let mut report = format!("РАСШИРЕННАЯ СТАТИСТИКА BEBEBE X\n\nВсего файлов: {}\nCLASS-файлов: {}\nВсего Java-вариантов от движков: {}\nФайлов в decompiled_best: {}\nJAR-библиотек: {}\nПакетов Java: {}\nМетодов (оценка): {}\nПолей (оценка): {}\nXML: {}\nJSON: {}\nДругих ресурсов: {}\nОбщий размер: {} МБ\n\nПАКЕТЫ:\n",
        files.len(), class_files, java.len(), best.len(), jars, packages.len(), methods, fields, xml, json, resources, total_bytes/1024/1024);
    for p in packages.iter().take(200) { report.push_str(p); report.push('\n'); }
    report.push_str("\nБИБЛИОТЕКИ:\n");
    for p in files.iter().filter(|p| ext(p)=="jar").take(100) {
        report.push_str(&p.strip_prefix(&root).unwrap_or(p).to_string_lossy()); report.push('\n');
    }
    fs::write(root.join("statistics_report.txt"), &report).map_err(|e| e.to_string())?;
    let mut dep = format!("АНАЛИЗ ЗАВИСИМОСТЕЙ\n\nCLASS-файлов: {}\nJAR-библиотек: {}\n\nНАЙДЕННЫЕ JAR:\n", class_files, jars);
    let mut package_paths = std::collections::BTreeSet::new();
    for p in files.iter().filter(|p| ext(p)=="jar") {
        dep.push_str(&p.strip_prefix(&root).unwrap_or(p).to_string_lossy()); dep.push('\n');
    }
    dep.push_str("\nПАКЕТЫ:\n");
    for p in files.iter().filter(|p| ext(p)=="class") {
        if let Some(parent) = p.parent().and_then(|v| v.strip_prefix(&root).ok()) {
            package_paths.insert(parent.to_string_lossy().replace("/", ".").replace("\\", "."));
        }
    }
    for p in package_paths.iter().take(250) { dep.push_str(p); dep.push('\n'); }
    fs::write(root.join("dependency_report.txt"), dep).map_err(|e| e.to_string())?;
    Ok(DirectoryAnalysisSummary { files:files.len(),class_files,java_variants:java.len(),best_java_files:best.len(),jars,xml,json,resources,java_methods_estimate:methods,java_fields_estimate:fields,packages:packages.into_iter().take(200).collect(),total_bytes,report })
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryCompareSummary { pub added: usize, pub removed: usize, pub changed: usize, pub report: String }

pub fn compare_directories(first: &Path, second: &Path, report_dir: &Path) -> Result<DirectoryCompareSummary,String> {
    use sha2::{Digest,Sha256};
    fn map_files(root:&Path)->Result<BTreeMap<String,PathBuf>,String>{
        let root=root.canonicalize().map_err(|e|e.to_string())?;
        let mut map=BTreeMap::new();
        for p in collect_all_files(&root,100_000)? {
            let rel=p.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&rel) { continue; }
            map.insert(rel,p);
        }
        Ok(map)
    }
    fn digest(path:&Path)->Result<[u8;32],String>{
        let mut h=Sha256::new(); let mut f=File::open(path).map_err(|e|e.to_string())?;
        let mut buf=[0u8;65536];
        loop { let n=f.read(&mut buf).map_err(|e|e.to_string())?; if n==0{break;} h.update(&buf[..n]); }
        Ok(h.finalize().into())
    }
    let a=map_files(first)?; let b=map_files(second)?;
    let added:Vec<_>=b.keys().filter(|k|!a.contains_key(*k)).cloned().collect();
    let removed:Vec<_>=a.keys().filter(|k|!b.contains_key(*k)).cloned().collect();
    let size_a=a.values().chain(b.values()).try_fold(0u64,|sum,p|fs::metadata(p).ok().map(|m|sum.saturating_add(m.len()))).ok_or("Unable to read comparison file metadata")?;
    if size_a>MAX_TOTAL_UNCOMPRESSED.saturating_mul(2){return Err("Directory comparison exceeds aggregate input limit".to_owned());}
    let mut changed=Vec::new();
    for (name,pa) in &a { if let Some(pb)=b.get(name) {
        let ma=fs::metadata(pa).map_err(|e|e.to_string())?; let mb=fs::metadata(pb).map_err(|e|e.to_string())?;
        if ma.len()!=mb.len() || digest(pa)?!=digest(pb)? { changed.push(name.clone()); }
    }}
    let mut report=format!("СРАВНЕНИЕ АРХИВОВ\n\nДобавлено: {}\nУдалено: {}\nИзменено: {}\n\nДОБАВЛЕННЫЕ ФАЙЛЫ:\n",added.len(),removed.len(),changed.len());
    for x in added.iter().take(200){report.push_str(&format!("+ {x}\n"));}
    report.push_str("\nУДАЛЁННЫЕ ФАЙЛЫ:\n"); for x in removed.iter().take(200){report.push_str(&format!("- {x}\n"));}
    report.push_str("\nИЗМЕНЁННЫЕ ФАЙЛЫ:\n"); for x in changed.iter().take(200){report.push_str(&format!("* {x}\n"));}
    fs::create_dir_all(report_dir).map_err(|e|e.to_string())?;
    fs::write(report_dir.join("compare_report.txt"),&report).map_err(|e|e.to_string())?;
    Ok(DirectoryCompareSummary{added:added.len(),removed:removed.len(),changed:changed.len(),report})
}


fn copy_recovery_file(src:&Path, src_root:&Path, dest_root:&Path, total:&mut u64, count:&mut usize)->Result<(),String>{
    let relative=src.strip_prefix(src_root).map_err(|e|e.to_string())?;
    let name=relative.to_string_lossy().replace('\\',"/");
    if !is_safe_archive_path(&name){return Err(format!("Unsafe recovered path: {name}"));}
    let dest=dest_root.join(relative);
    if let Some(parent)=dest.parent(){
        fs::create_dir_all(parent).map_err(|e|e.to_string())?;
        let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
        let canonical_root=dest_root.canonicalize().map_err(|e|e.to_string())?;
        if !canonical_parent.starts_with(&canonical_root){return Err("Recovered path escapes output".to_owned());}
    }
    let size=fs::metadata(src).map_err(|e|e.to_string())?.len();
    *total=total.saturating_add(size);*count+=1;
    if *count>MAX_ENTRIES||*total>MAX_TOTAL_UNCOMPRESSED{return Err("Recovered project exceeds file or size limits".to_owned());}
    fs::copy(src,&dest).map_err(|e|format!("Copy {name}: {e}"))?;
    Ok(())
}

pub fn create_recovered_project(root:&Path)->Result<serde_json::Value,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Analysis directory does not exist".to_owned());}
    let project=root.join("recovered_project");
    if project.exists(){fs::remove_dir_all(&project).map_err(|e|e.to_string())?;}
    let all=collect_all_files(&root,100_000)?;
    let best=root.join("decompiled_best");
    let best_files=if best.is_dir(){collect_all_files(&best,MAX_ENTRIES)?}else{Vec::new()};
    let use_best=best_files.iter().any(|p|p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false));
    let source=if use_best{best}else{root.join("decompiled")};
    let app=project.join("app");
    let java_root=app.join("src/main/java");
    let libs=app.join("libs");
    let assets=app.join("src/main/assets");
    for d in [&java_root,&libs,&assets]{fs::create_dir_all(d).map_err(|e|e.to_string())?;}
    let mut total=0u64;let mut copied=0usize;let mut java_count=0usize;let mut jar_count=0usize;let mut asset_count=0usize;let mut payload_count=0usize;
    if source.is_dir(){
        for p in collect_all_files(&source,MAX_ENTRIES)?{
            if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false){
                copy_recovery_file(&p,&source,&java_root,&mut total,&mut copied)?;java_count+=1;
            }
        }
    }
    let mut jar_names=std::collections::BTreeSet::new();
    for p in &all{
        if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("jar")).unwrap_or(false){
            let name=p.file_name().ok_or("JAR filename missing")?.to_string_lossy().to_string();
            if !jar_names.insert(name.clone()){continue;}
            let size=fs::metadata(p).map_err(|e|e.to_string())?.len();
            total=total.saturating_add(size);copied+=1;
            if copied>MAX_ENTRIES||total>MAX_TOTAL_UNCOMPRESSED{return Err("Recovered project exceeds file or size limits".to_owned());}
            fs::copy(p,libs.join(name)).map_err(|e|e.to_string())?;jar_count+=1;
        }
    }
    let asset_source=root.join("assets");
    if asset_source.is_dir(){for p in collect_all_files(&asset_source,MAX_ENTRIES)?{copy_recovery_file(&p,&asset_source,&assets,&mut total,&mut copied)?;asset_count+=1;}}
    let payload=project.join("recovered_payload");
    for name in ["res","lib","META-INF"]{
        let source_dir=root.join(name);if !source_dir.is_dir(){continue;}
        let dest=payload.join(name);fs::create_dir_all(&dest).map_err(|e|e.to_string())?;
        for p in collect_all_files(&source_dir,MAX_ENTRIES)?{copy_recovery_file(&p,&source_dir,&dest,&mut total,&mut copied)?;payload_count+=1;}
    }
    fs::write(project.join("settings.gradle"),"pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }\ndependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }\nrootProject.name = \"RecoveredProject\"\ninclude(\":app\")\n").map_err(|e|e.to_string())?;
    fs::write(project.join("build.gradle"),"plugins { id 'com.android.application' version '8.7.3' apply false }\n").map_err(|e|e.to_string())?;
    fs::write(app.join("build.gradle"),"plugins { id 'com.android.application' }\nandroid { namespace 'recovered.project'; compileSdk 35; defaultConfig { applicationId 'recovered.project'; minSdk 26; targetSdk 28; versionCode 1; versionName '1.0-recovered' }; compileOptions { sourceCompatibility JavaVersion.VERSION_17; targetCompatibility JavaVersion.VERSION_17 } }\ndependencies { implementation fileTree(dir: 'libs', include: ['*.jar']) }\n").map_err(|e|e.to_string())?;
    fs::write(app.join("src/main/AndroidManifest.xml"),"<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"><application android:label=\"Recovered project\" android:allowBackup=\"false\" android:supportsRtl=\"true\"></application></manifest>\n").map_err(|e|e.to_string())?;
    let readme=format!("# Recovered project\n\nJava source files copied: {java_count}\nJAR dependencies copied: {jar_count}\nAssets copied: {asset_count}\n\nThis is a reconstruction scaffold, not a guaranteed original project. Decompiled Java may be incomplete. Binary resources remain under recovered_payload and are not converted into editable Android resources. Original manifest, signing configuration, exact dependencies and launcher activity may not be recoverable.\n");
    fs::write(project.join("README_RECOVERY.md"),readme).map_err(|e|e.to_string())?;
    let workflow=project.join(".github/workflows/build-recovered.yml");
    fs::create_dir_all(workflow.parent().unwrap()).map_err(|e|e.to_string())?;
    fs::write(workflow,"name: Build recovered Android project\non:\n  workflow_dispatch:\n  push:\n    branches: [ main ]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-java@v5\n        with:\n          distribution: temurin\n          java-version: '17'\n      - uses: android-actions/setup-android@v4\n      - run: sdkmanager --install \"platforms;android-35\" \"build-tools;35.0.0\"\n      - uses: gradle/actions/setup-gradle@v4\n        with:\n          gradle-version: '8.9'\n      - run: gradle assembleDebug --stacktrace\n      - uses: actions/upload-artifact@v4\n        if: always()\n        with:\n          name: recovered-build-results\n          path: app/build/outputs/apk/**\n          if-no-files-found: warn\n").map_err(|e|e.to_string())?;
    let report=format!("GRADLE PROJECT GENERATED\n\nProject folder: recovered_project/\nJava source files copied: {java_count}\nJAR dependencies copied: {jar_count}\nAssets copied: {asset_count}\nPayload files copied: {payload_count}\n\nThe project is a reconstruction scaffold; build errors or missing dependencies may remain.\n");
    fs::write(root.join("recovery_report.txt"),&report).map_err(|e|e.to_string())?;
    Ok(serde_json::json!({"java_files":java_count,"jars":jar_count,"assets":asset_count,"payload_files":payload_count,"report":report}))
}



fn decompiler_quality_score(path:&Path)->Result<i64,String>{
    if fs::metadata(path).map_err(|e|e.to_string())?.len()>5*1024*1024{return Err("Java source exceeds 5 MiB scoring limit".to_owned());}
    let source=fs::read_to_string(path).map_err(|e|e.to_string())?;
    let non_empty=source.lines().filter(|l|!l.trim().is_empty()).count() as i64;
    let mut type_count=0i64;
    for token in source.split(|ch:char|!ch.is_ascii_alphanumeric()&&ch!='_'){
        if ["class","interface","enum","record"].contains(&token){type_count+=1;}
    }
    let lower=source.to_ascii_lowercase();
    let mut warnings=0i64;
    for term in ["decompilation failed","could not load","error decompiling","unsupported feature"]{
        warnings+=lower.match_indices(term).count() as i64;
    }
    Ok(non_empty+(source.len() as i64/80).min(2000)+type_count*25-warnings*250)
}

pub fn compare_decompiler_outputs(root:&Path)->Result<serde_json::Value,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut maps=Vec::<(&str,BTreeMap<String,PathBuf>)>::new();
    let mut aggregate_java_bytes=0u64;
    for (name,dir) in [("CFR","decompiled"),("Vineflower","decompiled_vineflower"),("Procyon","decompiled_procyon")]{
        let base=root.join(dir);let mut map=BTreeMap::new();
        if base.is_dir(){
            for p in collect_all_files(&base,20_000)?{
                if p.extension().and_then(|v|v.to_str()).map(|v|v.eq_ignore_ascii_case("java")).unwrap_or(false){
                    let size=fs::metadata(&p).map(|m|m.len()).unwrap_or(u64::MAX);
                    if size>5*1024*1024{continue;}
                    aggregate_java_bytes=aggregate_java_bytes.saturating_add(size);
                    if aggregate_java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
                    let rel=p.strip_prefix(&base).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
                    if is_safe_archive_path(&rel){map.insert(rel,p);}
                }
            }
        }
        maps.push((name,map));
    }
    let mut paths=std::collections::BTreeSet::new();
    for (_,map) in &maps{paths.extend(map.keys().cloned());}
    let best=root.join("decompiled_best");
    if best.exists(){fs::remove_dir_all(&best).map_err(|e|e.to_string())?;}
    fs::create_dir_all(&best).map_err(|e|e.to_string())?;
    let mut csv=String::from("java_path,cfr_score,vineflower_score,procyon_score,selected_engine\n");
    let mut best_count=0usize;let mut rows=0usize;let mut copied_bytes=0u64;
    for relative in paths{
        let mut scores:Vec<Option<i64>>=Vec::new();
        for (_,map) in &maps{
            scores.push(map.get(&relative).and_then(|p|decompiler_quality_score(p).ok()));
        }
        let mut winner:Option<(usize,i64)>=None;
        for (index,score) in scores.iter().enumerate(){
            if let Some(value)=score{if winner.map(|(_,best)|*value>best).unwrap_or(true){winner=Some((index,*value));}}
        }
        if let Some((index,_))=winner{
            let src=maps[index].1.get(&relative).unwrap();
            let dest=best.join(&relative);
            if let Some(parent)=dest.parent(){fs::create_dir_all(parent).map_err(|e|e.to_string())?;let canon=parent.canonicalize().map_err(|e|e.to_string())?;let base=best.canonicalize().map_err(|e|e.to_string())?;if !canon.starts_with(&base){return Err("Best Java path escapes output".to_owned());}}
            let size=fs::metadata(src).map_err(|e|e.to_string())?.len();copied_bytes=copied_bytes.saturating_add(size);
            if best_count>=20_000||copied_bytes>MAX_TOTAL_UNCOMPRESSED{return Err("Decompiler comparison exceeds output limits".to_owned());}
            fs::copy(src,&dest).map_err(|e|e.to_string())?;best_count+=1;
            let fields=vec![csv_quote(&relative),scores[0].map(|v|v.to_string()).unwrap_or_default(),scores[1].map(|v|v.to_string()).unwrap_or_default(),scores[2].map(|v|v.to_string()).unwrap_or_default(),maps[index].0.to_owned()];
            csv.push_str(&format!("{},{},{},{},{}\n",fields[0],csv_quote(&fields[1]),csv_quote(&fields[2]),csv_quote(&fields[3]),csv_quote(&fields[4])));
            rows+=1;
        }
    }
    fs::write(root.join("engine_comparison.csv"),csv).map_err(|e|e.to_string())?;
    let cfr_java=maps[0].1.len();
    Ok(serde_json::json!({"best_count":best_count,"comparison_rows":rows,"cfr_java_count":cfr_java}))
}

/// Lists files with an optional comma-separated set of extensions in one bounded traversal.
pub fn list_directory_files(root:&Path,extension:&str)->Result<Vec<String>,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut files=collect_all_files(&root,100_000)?;
    let extensions: Vec<String> = extension.split(',')
        .map(|value| value.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    if !extensions.is_empty(){
        files.retain(|p|p.extension().and_then(|v|v.to_str())
            .map(|value| extensions.iter().any(|ext| value.eq_ignore_ascii_case(ext)))
            .unwrap_or(false));
    }
    Ok(files.into_iter().map(|p|p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().replace('\\',"/")).collect())
}

pub fn search_directory_text(root:&Path, query:&str)->Result<Vec<String>,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if query.trim().is_empty(){return Err("Search query is empty".to_owned());}
    let q=query.to_lowercase(); let mut out=Vec::new();let mut total_read=0u64;
    for p in collect_all_files(&root,100_000)? {
        if out.len()>=200 { break; }
        let meta=match fs::metadata(&p){Ok(v)=>v,Err(_)=>continue};
        if meta.len()>2_000_000 {continue;}
        total_read=total_read.saturating_add(meta.len());
        if total_read>MAX_TOTAL_UNCOMPRESSED{break;}
        if let Ok(data)=fs::read(&p) {
            if String::from_utf8_lossy(&data).to_lowercase().contains(&q) {
                out.push(p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().into_owned());
            }
        }
    }
    Ok(out)
}


fn write_inventory_outputs(root: &Path, summary: &ModuleInventorySummary) -> Result<(), String> {
    let csv_path = root.join("module_inventory.csv");
    let mut csv_file = File::create(csv_path).map_err(|e| e.to_string())?;
    {
        let mut writer = csv::Writer::from_writer(&mut csv_file);
        writer.write_record(["category","name","premium","hidden","description","catalog_source","evidence_status","evidence_files"])
            .map_err(|e| e.to_string())?;
        for entry in &summary.entries {
            let paths = entry.path_matches.iter().chain(entry.text_matches.iter()).cloned().collect::<Vec<_>>().join("; ");
            writer.write_record([
                entry.item.category.as_str(), entry.item.name.as_str(),
                if entry.item.premium {"true"} else {"false"},
                if entry.item.hidden {"true"} else {"false"},
                entry.item.description.as_str(), entry.item.source.as_str(),
                entry.status.as_str(), paths.as_str()
            ]).map_err(|e| e.to_string())?;
        }
        writer.flush().map_err(|e| e.to_string())?;
    }

    let mut html = String::from("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Каталог модулей — BEBEBE X</title><style>body{font:15px system-ui;margin:20px;line-height:1.45}input{font:inherit;padding:9px;width:min(100%,520px)}table{border-collapse:collapse;width:100%;margin-top:16px}td,th{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid #9998}small{opacity:.7}</style></head><body><h1>Каталог модулей — статическая инвентаризация</h1>");
    html.push_str(&format!("<p>Записей: {} · совпадений в путях: {} · упоминаний в тексте: {} · без совпадений: {}</p><p>Совпадение имени не подтверждает наличие или работоспособность реализации.</p><input id=\"q\" type=\"search\" placeholder=\"Поиск по таблице\"><table><thead><tr><th>Категория</th><th>Модуль</th><th>Описание</th><th>Статус</th><th>Файлы</th><th>Источник</th></tr></thead><tbody>", summary.catalog_items, summary.matched_by_path, summary.matched_by_text_only, summary.no_evidence));
    for entry in &summary.entries {
        let paths = entry.path_matches.iter().chain(entry.text_matches.iter()).cloned().collect::<Vec<_>>().join("<br>");
        let flags = [if entry.item.premium {"premium"} else {""}, if entry.item.hidden {"hidden"} else {""}].into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
        html.push_str(&format!("<tr><td>{}</td><td><b>{}</b><br><small>{}</small></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&entry.item.category), html_escape(&entry.item.name), html_escape(&flags),
            html_escape(&entry.item.description), html_escape(&entry.status), html_escape(&paths), html_escape(&entry.item.source)));
    }
    html.push_str("</tbody></table><script>const q=document.getElementById('q');q.addEventListener('input',()=>{const v=q.value.toLowerCase();document.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.innerText.toLowerCase().includes(v));});</script></body></html>");
    fs::write(root.join("module_inventory.html"), html).map_err(|e| e.to_string())?;

    let mut report = String::from("ПОИСК КАТЕГОРИЙ МОДУЛЕЙ — RUST CORE\n\n");
    report.push_str(&format!("JSON просмотрено: {} · крупных пропущено: {} · ошибок: {}\nJava просмотрено: {} · крупных пропущено: {} · ошибок: {}\nУникальных записей каталога: {}\nPremium: {} · hidden: {}\nСовпадений в путях: {} · только текстовых упоминаний: {} · без совпадений: {}\n\n",
        summary.json_scanned, summary.json_oversized, summary.json_errors, summary.java_scanned,
        summary.java_oversized, summary.java_errors, summary.catalog_items, summary.premium_count,
        summary.hidden_count, summary.matched_by_path, summary.matched_by_text_only, summary.no_evidence));
    report.push_str("Сопоставление статическое и эвристическое. Оно не подтверждает наличие или работоспособность реализации; обфускация и динамическая регистрация могут скрывать связи.\n\n");
    report.push_str("\n=== ЭВРИСТИЧЕСКИЙ ПОИСК ПО JAVA ===\n");
    report.push_str(&format!("Java-файлов: {} · крупных пропущено: {} · ошибок чтения: {}\n", summary.java_scanned, summary.java_oversized, summary.java_errors));
    for (category, hits) in &summary.heuristic_categories {
        report.push_str(&format!("\n--- {} ({}) ---\n", category, hits.len()));
        if hits.is_empty() { report.push_str("Совпадений не найдено.\n"); }
        for hit in hits { report.push_str(&format!("{}\n", hit)); }
    }
    for entry in &summary.entries {
        report.push_str(&format!("• {} [{}] — {}\n  Категория: {}\n  Источник: {}\n",
            entry.item.name, [if entry.item.premium {"premium"} else {""}, if entry.item.hidden {"hidden"} else {""}].into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "),
            entry.status, entry.item.category, entry.item.source));
        if !entry.item.description.is_empty() { report.push_str(&format!("  {}\n", entry.item.description.chars().take(400).collect::<String>())); }
        for path in &entry.path_matches { report.push_str(&format!("  Путь: {}\n", path)); }
        for path in &entry.text_matches { report.push_str(&format!("  Упоминание: {}\n", path)); }
    }
    fs::write(root.join("module_categories_report.txt"), report).map_err(|e| e.to_string())?;
    Ok(())
}

/// Scans JSON module catalogs and decompiled Java sources with bounded file counts/sizes.
pub fn analyze_module_inventory(root: &Path) -> Result<ModuleInventorySummary, String> {
    if !root.is_dir() { return Err("Analysis directory does not exist".to_owned()); }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mut json_files = Vec::new();
    collect_files_limited(&root, "json", &mut json_files, 10_000)?;
    let mut catalog = Vec::new();
    let mut json_scanned = 0usize; let mut json_oversized = 0usize; let mut json_errors = 0usize;
    let mut json_bytes=0u64;
    for file in json_files {
        if catalog.len()>=5_000 { break; }
        let size = file.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
        if size > 5 * 1024 * 1024 { json_oversized += 1; continue; }
        json_bytes=json_bytes.saturating_add(size);
        if json_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let source = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        match fs::read_to_string(&file).ok().and_then(|s| parse_module_catalog(&s, &source).ok()) {
            Some(items) => { json_scanned += 1; catalog.extend(items.into_iter().take(5_000usize.saturating_sub(catalog.len()))); }
            None => json_errors += 1,
        }
    }
    catalog.sort_by(|a,b| a.category.to_lowercase().cmp(&b.category.to_lowercase()).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    catalog.dedup_by(|a,b| a.category.eq_ignore_ascii_case(&b.category) && a.name.eq_ignore_ascii_case(&b.name));
    let mut java_files = Vec::new();
    for dir in ["decompiled","decompiled_vineflower","decompiled_procyon"] {
        let path = root.join(dir);
        if path.is_dir() { collect_files_limited(&path, "java", &mut java_files, 20_000)?; }
    }
    let mut evidence: Vec<ModuleEvidence> = catalog.into_iter().map(|item| ModuleEvidence { item, status:"no_static_match".to_owned(), path_matches:Vec::new(), text_matches:Vec::new() }).collect();
    let category_rules: [(&str, &[&str]); 8] = [
        ("Combat", &["combat","killaura","aimassist","autoclick","triggerbot","velocity","reach","critical","autototem","antiknockback"]),
        ("Misc", &["misc","middleclick","spammer","macro","autoreconnect","chat","friend","waypoint"]),
        ("Movement", &["movement","speed","flight","fly","sprint","step","jesus","strafe","noslow","longjump"]),
        ("Player", &["player","inventory","scaffold","autoeat","fastplace","nofall","blink"]),
        ("Render", &["render","esp","hud","nametag","tracers","chams","shader","overlay","fullbright"]),
        ("World", &["world","timer","weather","xray","block","chunk","nuker","scanhud"]),
        ("Exploit", &["exploit","packet","crash","desync","bypass","disabler"]),
        ("Utility", &["utility","config","module","command","setting","toggle"]),
    ];
    let mut heuristic_categories: BTreeMap<String, Vec<String>> = category_rules.iter()
        .map(|(name, _)| ((*name).to_owned(), Vec::new())).collect();
    let mut path_patterns=Vec::new();let mut path_indexes=Vec::new();
    let mut text_patterns=Vec::new();let mut text_indexes=Vec::new();
    for (index,entry) in evidence.iter().enumerate(){
        let compact:String=entry.item.name.to_lowercase().chars().filter(|c|c.is_ascii_alphanumeric()).collect();
        if compact.len()>=5{path_patterns.push(compact);path_indexes.push(index);}
        let name=entry.item.name.to_lowercase();
        if name.len()>=4{text_patterns.push(name);text_indexes.push(index);}
    }
    let path_matcher=if path_patterns.is_empty(){None}else{Some(AhoCorasick::new(&path_patterns).map_err(|e|e.to_string())?)};
    let text_matcher=if text_patterns.is_empty(){None}else{Some(AhoCorasick::new(&text_patterns).map_err(|e|e.to_string())?)};
    let mut java_scanned=0usize; let mut java_oversized=0usize; let mut java_errors=0usize;
    let mut java_bytes=0u64;
    for file in java_files {
        let size=file.metadata().map(|m|m.len()).unwrap_or(u64::MAX);
        if size>2*1024*1024 { java_oversized+=1; continue; }
        java_bytes=java_bytes.saturating_add(size);
        if java_bytes>MAX_TOTAL_UNCOMPRESSED{break;}
        let text=match fs::read_to_string(&file) { Ok(v)=>v.to_lowercase(), Err(_)=>{java_errors+=1;continue;} };
        java_scanned+=1;
        let relative=file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let path_lower=relative.to_lowercase();
        let compact_path:String=path_lower.chars().filter(|c|c.is_ascii_alphanumeric()).collect();
        for (category, words) in &category_rules {
            let matched: Vec<&str> = words.iter().copied().filter(|word| {
                path_lower.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|part| part == *word)
                    || text.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|part| part == *word)
            }).take(4).collect();
            if !matched.is_empty() {
                let bucket = heuristic_categories.get_mut(*category).expect("category initialized");
                let line = format!("{}  [{}]", relative, matched.join(", "));
                if bucket.len() < 250 && !bucket.contains(&line) { bucket.push(line); }
            }
        }
        let mut path_hit=vec![false;evidence.len()];
        if let Some(matcher)=&path_matcher{
            for found in matcher.find_overlapping_iter(&compact_path){
                let index=path_indexes[found.pattern().as_usize()];
                path_hit[index]=true;
                let matches=&mut evidence[index].path_matches;
                if matches.len()<5&&!matches.contains(&relative){matches.push(relative.clone());}
            }
        }
        if let Some(matcher)=&text_matcher{
            for found in matcher.find_overlapping_iter(&text){
                let index=text_indexes[found.pattern().as_usize()];
                if path_hit[index]{continue;}
                let matches=&mut evidence[index].text_matches;
                if matches.len()<5&&!matches.contains(&relative){matches.push(relative.clone());}
            }
        }
    }
    let matched_by_path=evidence.iter().filter(|e|!e.path_matches.is_empty()).count();
    let matched_by_text_only=evidence.iter().filter(|e|e.path_matches.is_empty()&&!e.text_matches.is_empty()).count();
    let no_evidence=evidence.len().saturating_sub(matched_by_path+matched_by_text_only);
    for entry in &mut evidence {
        entry.status=(if !entry.path_matches.is_empty() {"path_name_match"} else if !entry.text_matches.is_empty() {"java_text_mention"} else {"no_static_match"}).to_owned();
    }
    let summary=ModuleInventorySummary {
        json_scanned,json_oversized,json_errors,java_scanned,java_oversized,java_errors,
        catalog_items:evidence.len(),matched_by_path,matched_by_text_only,no_evidence,heuristic_categories,
        premium_count:evidence.iter().filter(|e|e.item.premium).count(),
        hidden_count:evidence.iter().filter(|e|e.item.hidden).count(),entries:evidence
    };
    write_inventory_outputs(&root,&summary)?;
    Ok(summary)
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

pub fn extract_archive_all<R: Read + Seek>(reader: R, output_dir: &Path) -> Result<usize,String> {
    let mut archive=zip::ZipArchive::new(reader).map_err(|e|format!("ZIP open failed: {e}"))?;
    if archive.len()>MAX_ENTRIES{return Err(format!("Archive has {} entries; limit is {}",archive.len(),MAX_ENTRIES));}
    fs::create_dir_all(output_dir).map_err(|e|e.to_string())?;
    let root=output_dir.canonicalize().map_err(|e|e.to_string())?;
    let mut count=0usize; let mut total=0u64; let mut buf=[0u8;32768];
    for index in 0..archive.len(){
        let mut entry=archive.by_index(index).map_err(|e|format!("ZIP entry {index}: {e}"))?;
        let name=entry.name().to_owned();
        if !is_safe_archive_path(&name){continue;}
        if entry.unix_mode().map(|m|(m&0o170000)==0o120000).unwrap_or(false){continue;}
        let destination=root.join(Path::new(&name));
        if !destination.starts_with(&root){return Err(format!("Unsafe archive path: {name}"));}
        if entry.is_dir(){
            fs::create_dir_all(&destination).map_err(|e|format!("Create directory {name}: {e}"))?;
            let canonical=destination.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){return Err(format!("Directory escapes output: {name}"));}
            continue;
        }
        if let Some(parent)=destination.parent(){
            fs::create_dir_all(parent).map_err(|e|format!("Create parent for {name}: {e}"))?;
            let canonical=parent.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){return Err(format!("Parent escapes output: {name}"));}
        }
        let mut output=OpenOptions::new().write(true).create_new(true).open(&destination)
            .map_err(|e|format!("Create extracted file {name}: {e}"))?;
        loop{
            let n=entry.read(&mut buf).map_err(|e|format!("Read {name}: {e}"))?;
            if n==0{break;}
            total=total.saturating_add(n as u64);
            if total>MAX_TOTAL_UNCOMPRESSED{return Err("Archive extraction exceeds 512 MiB limit".to_owned());}
            output.write_all(&buf[..n]).map_err(|e|format!("Write {name}: {e}"))?;
        }
        count+=1;
    }
    Ok(count)
}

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
        // Refuse existing files/symlinks and duplicate ZIP entries.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
            .map_err(|e| format!("Create new file {name}: {e}"))?;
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
fn add_resource_directory_to_zip(
    root: &Path,
    current: &Path,
    writer: &mut zip::ZipWriter<File>,
    count: &mut usize,
    total: &mut u64,
) -> Result<(), String> {
    let entries = fs::read_dir(current).map_err(|e| format!("Read resource directory failed: {e}"))?;
    for item in entries {
        let item = item.map_err(|e| e.to_string())?;
        let file_type = item.file_type().map_err(|e| e.to_string())?;
        if file_type.is_symlink() { continue; }
        let path = item.path();
        if file_type.is_dir() {
            add_resource_directory_to_zip(root, &path, writer, count, total)?;
            continue;
        }
        if !file_type.is_file() { continue; }
        let canonical = path.canonicalize().map_err(|e| e.to_string())?;
        if !canonical.starts_with(root) { return Err("Resource path escapes export directory".to_owned()); }
        let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
        let name = relative.to_string_lossy().replace('\\', "/");
        if !is_safe_archive_path(&name) || !is_allowed_resource(&name) { continue; }
        *count += 1;
        if *count > MAX_ENTRIES { return Err("Resource export exceeds 20,000 files".to_owned()); }
        let mut input = File::open(&canonical).map_err(|e| e.to_string())?;
        let mut options = zip::write::SimpleFileOptions::default();
        options = options.compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(name.clone(), options).map_err(|e| format!("ZIP entry {name}: {e}"))?;
        let mut buffer = [0u8; 32 * 1024];
        loop {
            let n = input.read(&mut buffer).map_err(|e| format!("Read {name}: {e}"))?;
            if n == 0 { break; }
            *total = total.saturating_add(n as u64);
            if *total > MAX_TOTAL_UNCOMPRESSED { return Err("Resource export exceeds 512 MiB".to_owned()); }
            writer.write_all(&buffer[..n]).map_err(|e| format!("Write ZIP {name}: {e}"))?;
        }
    }
    Ok(())
}

/// Creates a ZIP containing only allowlisted, non-executable resource files.
pub fn create_resource_zip(source_dir: &Path, output_file: &Path) -> Result<(usize, u64), String> {
    let root = source_dir.canonicalize().map_err(|e| format!("Source directory error: {e}"))?;
    if !root.is_dir() { return Err("Resource source is not a directory".to_owned()); }
    let output_parent = output_file.parent().unwrap_or_else(|| Path::new("."));
    let canonical_output_parent = output_parent.canonicalize()
        .map_err(|e| format!("ZIP output directory error: {e}"))?;
    if canonical_output_parent.starts_with(&root) {
        return Err("ZIP output must be outside the resource source directory".to_owned());
    }
    if output_file.exists() { fs::remove_file(output_file).map_err(|e| e.to_string())?; }
    let file = File::create(output_file).map_err(|e| format!("Create ZIP failed: {e}"))?;
    let mut writer = zip::ZipWriter::new(file);
    let mut count = 0usize;
    let mut total = 0u64;
    if let Err(error) = add_resource_directory_to_zip(&root, &root, &mut writer, &mut count, &mut total) {
        drop(writer);
        let _ = fs::remove_file(output_file);
        return Err(error);
    }
    writer.finish().map_err(|e| format!("Finish ZIP failed: {e}"))?;
    Ok((count, total))
}


pub fn create_directory_zip(source_dir: &Path, output_file: &Path) -> Result<(usize,u64),String> {
    let root=source_dir.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Export source is not a directory".to_owned());}
    let parent=output_file.parent().unwrap_or_else(||Path::new(".")).canonicalize().map_err(|e|e.to_string())?;
    if parent.starts_with(&root){return Err("ZIP output must be outside source directory".to_owned());}
    let file=OpenOptions::new().write(true).create_new(true).open(output_file).map_err(|e|format!("Create ZIP output failed: {e}"))?;
    let mut writer=zip::ZipWriter::new(file);
    let mut count=0usize; let mut total=0u64;
    let result=(||->Result<(),String>{
        for path in collect_all_files(&root,MAX_ENTRIES+1)? {
            let canonical=path.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root) {continue;}
            let name=canonical.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&name){continue;}
            count+=1;
            if count>MAX_ENTRIES{return Err("Export exceeds 20,000 files".to_owned());}
            let mut input=File::open(&canonical).map_err(|e|e.to_string())?;
            writer.start_file(name.clone(),zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).map_err(|e|format!("ZIP entry {name}: {e}"))?;
            let mut buf=[0u8;32768];
            loop{let n=input.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break;}total=total.saturating_add(n as u64);if total>MAX_TOTAL_UNCOMPRESSED{return Err("Export exceeds 512 MiB".to_owned());}writer.write_all(&buf[..n]).map_err(|e|e.to_string())?;}
        }
        Ok(())
    })();
    if let Err(e)=result{drop(writer);let _=fs::remove_file(output_file);return Err(e);}
    writer.finish().map_err(|e|e.to_string())?;
    Ok((count,total))
}




fn safe_java_identifier(value:&str)->String{
    let cleaned:String=value.chars().map(|ch|if ch.is_ascii_alphanumeric()||ch=='_'||ch=='$'{ch}else{'_'}).collect();
    if cleaned.is_empty(){"Unknown".to_owned()}else if cleaned.chars().next().map(|v|v.is_ascii_digit()).unwrap_or(false){format!("_{cleaned}")}else{cleaned}
}

pub fn write_decompiler_java(root:&Path,engine:&str,class_name:&str,source:&str)->Result<String,String>{
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("Decompiler output root is not a directory".to_owned());}
    let engine_dir=match engine{"cfr"=>"decompiled","procyon"=>"decompiled_procyon",_=>return Err("Unsupported decompiler output engine".to_owned())};
    let base=root.join(engine_dir);fs::create_dir_all(&base).map_err(|e|e.to_string())?;
    let package=source.lines().find_map(|line|{
        let trimmed=line.trim();
        trimmed.strip_prefix("package ").and_then(|v|v.strip_suffix(';')).map(str::trim).filter(|v|!v.is_empty())
    });
    let normalized=class_name.replace('\\',"/");
    let leaf=normalized.rsplit('/').next().unwrap_or(&normalized);
    let leaf=leaf.strip_suffix(".class").or_else(||leaf.strip_suffix(".java")).unwrap_or(leaf);
    let simple=safe_java_identifier(leaf.rsplit('.').next().unwrap_or(leaf));
    let fallback=Path::new(&normalized).parent()
        .map(|p|p.to_string_lossy().replace('\\',"/").replace('/',"."))
        .filter(|v|!v.is_empty())
        .or_else(||normalized.rsplit_once('.').map(|(prefix,_)|prefix.to_owned()))
        .unwrap_or_default();
    let package_name=package.map(str::to_owned).unwrap_or(fallback);
    let mut relative=PathBuf::new();
    if !package_name.is_empty(){for part in package_name.split('.').filter(|v|!v.is_empty()){relative.push(safe_java_identifier(part));}}
    relative.push(format!("{simple}.java"));
    if !is_safe_archive_path(&relative.to_string_lossy().replace('\\',"/")){return Err("Unsafe Java output path".to_owned());}
    let output=base.join(&relative);
    let parent=output.parent().ok_or("Missing Java output parent")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
    let canonical_base=base.canonicalize().map_err(|e|e.to_string())?;
    if !canonical_parent.starts_with(&canonical_base){return Err("Java output escapes decompiler directory".to_owned());}
    if fs::symlink_metadata(&output).map(|m|m.file_type().is_symlink()).unwrap_or(false){return Err("Refusing to overwrite symlink Java output".to_owned());}
    fs::write(&output,source).map_err(|e|e.to_string())?;
    Ok(relative.to_string_lossy().replace('\\',"/"))
}


pub fn copy_decompiler_fallback(root:&Path,relative:&str)->Result<String,String>{
    if !is_safe_archive_path(relative){return Err("Unsafe fallback Java path".to_owned());}
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut source=None;
    for dir in ["decompiled_vineflower","decompiled"]{
        let candidate=root.join(dir).join(relative);
        if candidate.is_file(){
            let canonical=candidate.canonicalize().map_err(|e|e.to_string())?;
            if canonical.starts_with(&root.join(dir).canonicalize().map_err(|e|e.to_string())?){
                source=Some(canonical);break;
            }
        }
    }
    let source=source.ok_or("No fallback Java source found")?;
    let base=root.join("decompiled_procyon");fs::create_dir_all(&base).map_err(|e|e.to_string())?;
    let output=base.join(relative);
    let parent=output.parent().ok_or("Missing fallback output parent")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let canonical_parent=parent.canonicalize().map_err(|e|e.to_string())?;
    if !canonical_parent.starts_with(base.canonicalize().map_err(|e|e.to_string())?){return Err("Fallback output escapes Procyon directory".to_owned());}
    if fs::symlink_metadata(&output).map(|m|m.file_type().is_symlink()).unwrap_or(false){return Err("Refusing to overwrite fallback symlink".to_owned());}
    fs::copy(source,&output).map_err(|e|e.to_string())?;
    Ok(relative.to_owned())
}

pub fn create_class_index_jar(source_dir:&Path,output_file:&Path)->Result<(usize,u64),String>{
    let root=source_dir.canonicalize().map_err(|e|e.to_string())?;
    if !root.is_dir(){return Err("CLASS index source is not a directory".to_owned());}
    let parent=output_file.parent().unwrap_or_else(||Path::new(".")).canonicalize().map_err(|e|e.to_string())?;
    if parent.starts_with(&root){return Err("CLASS index output must be outside source directory".to_owned());}
    let file=OpenOptions::new().write(true).create_new(true).open(output_file).map_err(|e|format!("Create CLASS index failed: {e}"))?;
    let mut writer=zip::ZipWriter::new(file);
    let mut count=0usize;let mut total=0u64;
    let mut class_files=Vec::new();
    collect_files_limited(&root,"class",&mut class_files,MAX_ENTRIES+1)?;
    let result=(||->Result<(),String>{
        for path in class_files{
            let canonical=path.canonicalize().map_err(|e|e.to_string())?;
            if !canonical.starts_with(&root){continue;}
            let name=canonical.strip_prefix(&root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/");
            if !is_safe_archive_path(&name){continue;}
            count+=1;if count>MAX_ENTRIES{return Err("CLASS index exceeds 20,000 entries".to_owned());}
            let mut input=File::open(&canonical).map_err(|e|e.to_string())?;
            writer.start_file(name.clone(),zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).map_err(|e|format!("CLASS index entry {name}: {e}"))?;
            let mut buffer=[0u8;32768];
            loop{let n=input.read(&mut buffer).map_err(|e|e.to_string())?;if n==0{break;}total=total.saturating_add(n as u64);if total>MAX_TOTAL_UNCOMPRESSED{return Err("CLASS index exceeds 512 MiB".to_owned());}writer.write_all(&buffer[..n]).map_err(|e|e.to_string())?;}
        }
        Ok(())
    })();
    if let Err(e)=result{drop(writer);let _=fs::remove_file(output_file);return Err(e);}
    writer.finish().map_err(|e|e.to_string())?;
    Ok((count,total))
}

pub fn read_class_bytes_bounded(path:&Path)->Result<Vec<u8>,String>{
    let mut file=File::open(path).map_err(|e|e.to_string())?;
    let size=file.metadata().map_err(|e|e.to_string())?.len();
    const LIMIT:u64=16*1024*1024;
    if size==0||size>LIMIT{return Err("CLASS file is empty or exceeds 16 MiB Procyon read limit".to_owned());}
    let mut bytes=Vec::with_capacity(size as usize);
    file.take(LIMIT+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len() as u64>LIMIT{return Err("CLASS file grew beyond 16 MiB read limit".to_owned());}
    if bytes.get(0..4)!=Some(&[0xCA,0xFE,0xBA,0xBE]){return Err("Invalid JVM CLASS magic".to_owned());}
    Ok(bytes)
}

pub fn minimal_sentinel_class_bytes()->Vec<u8>{
    let mut out=vec![0xCA,0xFE,0xBA,0xBE,0,0,0,52,0,5];
    let name="bebebe/internal/MissingClassSentinel";
    out.push(1);out.extend_from_slice(&(name.len() as u16).to_be_bytes());out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[7,0,1]);
    let object="java/lang/Object";
    out.push(1);out.extend_from_slice(&(object.len() as u16).to_be_bytes());out.extend_from_slice(object.as_bytes());
    out.extend_from_slice(&[7,0,3,0,1,0,2,0,4,0,0,0,0,0,0,0,0]);
    out
}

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
                let decoded = decode_modified_utf8(data);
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


#[derive(Debug, Clone, Serialize)]
pub struct ClassMethodReference {
    pub owner: String,
    pub name: String,
    pub descriptor: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassFieldInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub attributes: Vec<String>,
    pub constant_value_index: Option<u16>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JvmControlFlowSummary {
    pub instruction_count: usize,
    pub basic_block_count: usize,
    pub branch_count: usize,
    pub conditional_branch_count: usize,
    pub switch_count: usize,
    pub invalid_branch_targets: usize,
    pub exception_handler_count: usize,
    pub valid_exception_handlers: usize,
    pub invalid_exception_ranges: usize,
    pub exception_edge_count: usize,
    pub max_stack_height: usize,
    pub stack_underflow_count: usize,
    pub stack_analysis_complete: bool,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassMethodInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub attributes: Vec<String>,
    pub code_attribute_bytes: Option<u32>,
    pub signature: Option<String>,
    pub declared_exceptions: Vec<String>,
    pub invocations: Vec<ClassMethodReference>,
    pub control_flow: Option<JvmControlFlowSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassStructureReport {
    pub class_name: String,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub method_references: Vec<ClassMethodReference>,
    pub fields: Vec<ClassFieldInfo>,
    pub methods: Vec<ClassMethodInfo>,
    pub fields_count: u16,
    pub methods_count: u16,
    pub class_attributes: Vec<String>,
    pub major_version: u16,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
enum CpItem {
    Empty,
    Utf8(String),
    Class(u16),
    NameAndType(u16, u16),
    Ref(u8, u16, u16),
    InvokeDynamic(u16),
    Other,
}


fn decode_modified_utf8(bytes:&[u8])->String{
    let mut units=Vec::<u16>::with_capacity(bytes.len());
    let mut i=0usize;
    while i<bytes.len(){
        let b=bytes[i];
        if b&0x80==0{units.push(b as u16);i+=1;}
        else if b&0xE0==0xC0 && i+1<bytes.len() && bytes[i+1]&0xC0==0x80{
            units.push((((b&0x1F) as u16)<<6)|((bytes[i+1]&0x3F) as u16));i+=2;
        }else if b&0xF0==0xE0 && i+2<bytes.len() && bytes[i+1]&0xC0==0x80 && bytes[i+2]&0xC0==0x80{
            units.push((((b&0x0F) as u16)<<12)|(((bytes[i+1]&0x3F) as u16)<<6)|((bytes[i+2]&0x3F) as u16));i+=3;
        }else{units.push(0xFFFD);i+=1;}
    }
    String::from_utf16_lossy(&units)
}

fn class_u16(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    let v = bytes.get(*pos..pos.checked_add(2).ok_or("CLASS offset overflow")?)
        .ok_or("Truncated CLASS structure")?;
    *pos += 2;
    Ok(u16::from_be_bytes([v[0], v[1]]))
}

fn cp_utf8(pool: &[CpItem], index: u16) -> Result<String, String> {
    match pool.get(index as usize) {
        Some(CpItem::Utf8(v)) => Ok(v.clone()),
        _ => Err(format!("Invalid CONSTANT_Utf8 index {index}")),
    }
}


fn resolve_invocation(pool:&[CpItem],index:u16)->Option<ClassMethodReference>{
    match pool.get(index as usize)? {
        CpItem::Ref(tag,owner_index,nat_index) if *tag==10||*tag==11=>{
            let owner=cp_class_name(pool,*owner_index).ok()?;
            if let CpItem::NameAndType(name,desc)=pool.get(*nat_index as usize)?{
                Some(ClassMethodReference{owner,name:cp_utf8(pool,*name).ok()?,descriptor:cp_utf8(pool,*desc).ok()?,kind:if *tag==11{"interface_method"}else{"method"}.to_owned()})
            }else{None}
        }
        CpItem::InvokeDynamic(nat_index)=>{
            if let CpItem::NameAndType(name,desc)=pool.get(*nat_index as usize)?{
                Some(ClassMethodReference{owner:"<invokedynamic>".to_owned(),name:cp_utf8(pool,*name).ok()?,descriptor:cp_utf8(pool,*desc).ok()?,kind:"invokedynamic".to_owned()})
            }else{None}
        }
        _=>None
    }
}

fn method_descriptor_stack_effect(descriptor: &str, has_receiver: bool) -> Option<(usize, usize)> {
    fn field_slots(bytes: &[u8], at: &mut usize) -> Option<usize> {
        let first = *bytes.get(*at)?;
        *at += 1;
        match first {
            b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => Some(1),
            b'J' | b'D' => Some(2),
            b'L' => {
                let start = *at;
                while *bytes.get(*at)? != b';' { *at += 1; }
                if *at == start { return None; }
                *at += 1;
                Some(1)
            }
            b'[' => {
                while bytes.get(*at) == Some(&b'[') { *at += 1; }
                let slots = field_slots(bytes, at)?;
                if slots == 0 { None } else { Some(1) }
            }
            _ => None,
        }
    }
    let bytes = descriptor.as_bytes();
    if bytes.first() != Some(&b'(') { return None; }
    let mut at = 1usize;
    let mut pop = usize::from(has_receiver);
    while bytes.get(at) != Some(&b')') {
        pop = pop.checked_add(field_slots(bytes, &mut at)?)?;
    }
    at += 1;
    let push = if bytes.get(at) == Some(&b'V') {
        at += 1;
        0
    } else {
        field_slots(bytes, &mut at)?
    };
    if at != bytes.len() { return None; }
    Some((pop, push))
}

fn field_descriptor_slots(descriptor: &str) -> Option<usize> {
    let bytes = descriptor.as_bytes();
    let mut at = 0usize;
    let slots = match *bytes.get(at)? {
        b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => { at += 1; 1 }
        b'J' | b'D' => { at += 1; 2 }
        b'L' => {
            at += 1;
            let start = at;
            while *bytes.get(at)? != b';' { at += 1; }
            if at == start { return None; }
            at += 1;
            1
        }
        b'[' => {
            while bytes.get(at) == Some(&b'[') { at += 1; }
            match *bytes.get(at)? {
                b'B' | b'C' | b'F' | b'I' | b'S' | b'Z' => at += 1,
                b'L' => {
                    at += 1;
                    let start = at;
                    while *bytes.get(at)? != b';' { at += 1; }
                    if at == start { return None; }
                    at += 1;
                }
                _ => return None,
            }
            1
        }
        _ => return None,
    };
    if at == bytes.len() { Some(slots) } else { None }
}

fn field_instruction_stack_effect(op: u8, code: &[u8], pc: usize, pool: &[CpItem]) -> Option<(usize, usize, usize)> {
    if !(0xb2..=0xb5).contains(&op) { return None; }
    let operands = code.get(pc..pc.checked_add(3)?)?;
    let index = u16::from_be_bytes([operands[1], operands[2]]);
    let CpItem::Ref(9, _, nat_index) = pool.get(index as usize)? else { return None; };
    let CpItem::NameAndType(_, descriptor_index) = pool.get(*nat_index as usize)? else { return None; };
    let descriptor = cp_utf8(pool, *descriptor_index).ok()?;
    let slots = field_descriptor_slots(&descriptor)?;
    let (pop, push) = match op {
        0xb2 => (0, slots),
        0xb3 => (slots, 0),
        0xb4 => (1, slots),
        0xb5 => (slots.checked_add(1)?, 0),
        _ => return None,
    };
    Some((3, pop, push))
}

fn invocation_instruction_stack_effect(
    op: u8, code: &[u8], pc: usize, pool: &[CpItem]
) -> Option<(usize, usize, usize)> {
    let len = match op { 0xb9 | 0xba => 5, 0xb6..=0xb8 => 3, _ => return None };
    let operands = code.get(pc..pc.checked_add(len)?)?;
    let index = u16::from_be_bytes([operands[1], operands[2]]);
    let entry = pool.get(index as usize)?;
    let valid_kind = match (op, entry) {
        (0xb6, CpItem::Ref(10, _, _)) => true,
        (0xb7 | 0xb8, CpItem::Ref(tag, _, _)) => *tag == 10 || *tag == 11,
        (0xb9, CpItem::Ref(11, _, _)) => true,
        (0xba, CpItem::InvokeDynamic(_)) => true,
        _ => false,
    };
    if !valid_kind { return None; }
    let reference = resolve_invocation(pool, index)?;
    let has_receiver = matches!(op, 0xb6 | 0xb7 | 0xb9);
    let (pop, push) = method_descriptor_stack_effect(&reference.descriptor, has_receiver)?;
    if op == 0xb9 {
        if operands[3] as usize != pop || operands[3] == 0 || operands[4] != 0 { return None; }
    }
    if op == 0xba && (operands[3] != 0 || operands[4] != 0) { return None; }
    Some((len, pop, push))
}

/// Bounded structural CFG pass: identifies instruction boundaries and basic-block leaders.
/// It models structural exception-handler edges but does not evaluate stack types or semantic reachability.
pub fn analyze_jvm_control_flow(code: &[u8]) -> JvmControlFlowSummary {
    analyze_jvm_control_flow_with_exceptions(code, &[])
}

fn analyze_jvm_control_flow_with_exceptions(code: &[u8], exception_ranges: &[(usize, usize, usize)]) -> JvmControlFlowSummary {
    analyze_jvm_control_flow_with_pool(code, exception_ranges, None)
}

fn analyze_jvm_control_flow_with_pool(code: &[u8], exception_ranges: &[(usize, usize, usize)], pool: Option<&[CpItem]>) -> JvmControlFlowSummary {
    use std::collections::BTreeSet;
    let mut leaders = BTreeSet::new();
    let mut instruction_boundaries = BTreeSet::new();
    if !code.is_empty() { leaders.insert(0usize); }
    instruction_boundaries.insert(code.len());
    let mut pc = 0usize;
    let mut instruction_count = 0usize;
    let mut branch_count = 0usize;
    let mut conditional_branch_count = 0usize;
    let mut switch_count = 0usize;
    let mut invalid_branch_targets = 0usize;
    let mut pending_branch_targets = Vec::<usize>::new();
    let mut complete = true;
    while pc < code.len() {
        instruction_boundaries.insert(pc);
        let op = code[pc];
        let mut len = match op {
            0x10|0x12|0x15..=0x19|0x36..=0x3a|0xa9|0xbc => 2,
            0x11|0x13|0x14|0x84|0x99..=0xa8|0xb2..=0xb8|0xbb|0xbd|0xc0|0xc1|0xc6|0xc7 => 3,
            0xb9|0xba|0xc8|0xc9 => 5,
            0xc5 => 4,
            0xc4 => {
                if pc+1>=code.len(){complete=false;break;}
                if code[pc+1]==0x84 {6} else {4}
            }
            0xaa => {
                let pad=(4-((pc+1)%4))%4; let base=pc+1+pad;
                if base+12>code.len(){complete=false;break;}
                let low=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap()) as i64;
                let high=i32::from_be_bytes(code[base+8..base+12].try_into().unwrap()) as i64;
                let n=high-low+1;
                if n<0 || n>65536 {complete=false;break;}
                switch_count+=1; branch_count+=1;
                let default=i32::from_be_bytes(code[base..base+4].try_into().unwrap()) as i64;
                let mut offsets=vec![default];
                let table=base+12;
                for k in 0..n as usize {
                    let at=table+k*4;
                    if at+4>code.len(){complete=false;break;}
                    offsets.push(i32::from_be_bytes(code[at..at+4].try_into().unwrap()) as i64);
                }
                if !complete {break;}
                for off in offsets {
                    let target=pc as i64+off;
                    if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
                    else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
                }
                if pc+1+pad+12+(n as usize)*4 < code.len(){leaders.insert(pc+1+pad+12+(n as usize)*4);}
                1+pad+12+(n as usize)*4
            }
            0xab => {
                let pad=(4-((pc+1)%4))%4; let base=pc+1+pad;
                if base+8>code.len(){complete=false;break;}
                let pairs=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                if pairs<0 || pairs>65536 {complete=false;break;}
                switch_count+=1; branch_count+=1;
                let default=i32::from_be_bytes(code[base..base+4].try_into().unwrap()) as i64;
                let mut offsets=vec![default];
                for k in 0..pairs as usize {
                    let at=base+8+k*8+4;
                    if at+4>code.len(){complete=false;break;}
                    offsets.push(i32::from_be_bytes(code[at..at+4].try_into().unwrap()) as i64);
                }
                if !complete {break;}
                for off in offsets {
                    let target=pc as i64+off;
                    if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
                    else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
                }
                let total=1+pad+8+(pairs as usize)*8;
                if pc+total<code.len(){leaders.insert(pc+total);}
                total
            }
            _ => 1,
        };
        if len==0 || pc.saturating_add(len)>code.len(){complete=false;break;}
        let is_short_branch=(0x99..=0xa8).contains(&op)||op==0xc6||op==0xc7;
        let is_wide_branch=op==0xc8||op==0xc9;
        if is_short_branch || is_wide_branch {
            branch_count+=1;
            let is_conditional=(0x99..=0xa6).contains(&op)||op==0xc6||op==0xc7;
            if is_conditional {conditional_branch_count+=1;}
            let offset=if is_wide_branch {
                i32::from_be_bytes(code[pc+1..pc+5].try_into().unwrap()) as i64
            } else {
                i16::from_be_bytes([code[pc+1],code[pc+2]]) as i64
            };
            let target=pc as i64+offset;
            if target<0 || target>=code.len() as i64 {invalid_branch_targets+=1;}
            else {leaders.insert(target as usize); pending_branch_targets.push(target as usize);}
            // The instruction after any branch starts a new block, even when
            // an unconditional transfer makes that block unreachable.
            if pc+len<code.len(){leaders.insert(pc+len);}
        } else if matches!(op,0xac..=0xb1|0xbf) {
            if pc+len<code.len(){leaders.insert(pc+len);}
        }
        pc+=len;
        instruction_count+=1;
    }
    if pc!=code.len(){complete=false;}
    for target in pending_branch_targets {
        if !instruction_boundaries.contains(&target) { invalid_branch_targets += 1; }
    }
    let mut valid_exception_handlers=0usize;
    let mut invalid_exception_ranges=0usize;
    let mut exception_edge_count=0usize;
    for &(start, end, handler) in exception_ranges {
        let valid = start < end && end <= code.len()
            && instruction_boundaries.contains(&start)
            && instruction_boundaries.contains(&end)
            && instruction_boundaries.contains(&handler)
            && handler < code.len();
        if !valid {
            invalid_exception_ranges += 1;
            continue;
        }
        valid_exception_handlers += 1;
        leaders.insert(start);
        if end < code.len() { leaders.insert(end); }
        leaders.insert(handler);
        exception_edge_count += leaders.range(start..end).count();
    }
    let (max_stack_height, stack_underflow_count, stack_analysis_complete) =
        analyze_linear_jvm_stack_height(code, exception_ranges, pool);
    JvmControlFlowSummary{instruction_count,basic_block_count:leaders.len(),branch_count,
        conditional_branch_count,switch_count,invalid_branch_targets,
        exception_handler_count:exception_ranges.len(),valid_exception_handlers,
        invalid_exception_ranges,exception_edge_count,max_stack_height,stack_underflow_count,
        stack_analysis_complete,complete}
}

/// Conservative first-pass stack-height check. It deliberately stops at control-flow,
/// calls, category-2 values and unsupported instructions; it is not a JVM verifier.
fn analyze_linear_jvm_stack_height(code: &[u8], exception_ranges: &[(usize, usize, usize)], pool: Option<&[CpItem]>) -> (usize, usize, bool) {
    // Bounded work-list analysis for a category-1 subset. Unlike the earlier
    // linear pass, conditional branches now propagate heights to both successors
    // and require equal heights at merge points.
    #[derive(Clone, Copy)]
    struct Insn { len: usize, pop: usize, push: usize, branch: i8 }
    // branch: 0=fall through, 1=conditional, 2=unconditional, 3=terminal
    let mut instructions = BTreeMap::<usize, Insn>::new();
    let mut switch_targets = BTreeMap::<usize, Vec<usize>>::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let insn = match op {
            0xaa | 0xab => {
                let padding = (4 - ((pc + 1) % 4)) % 4;
                let base = pc.checked_add(1 + padding).ok_or(()) ;
                let Ok(base) = base else { return (0,0,false); };
                let Some(header_end) = base.checked_add(if op == 0xaa { 12 } else { 8 }) else { return (0,0,false); };
                if header_end > code.len() { return (0,0,false); }
                let default = i32::from_be_bytes(code[base..base+4].try_into().unwrap());
                let mut targets = Vec::new();
                let Some(default_target) = (pc as i64).checked_add(default as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                targets.push(default_target);
                let payload_bytes = if op == 0xaa {
                    let low = i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                    let high = i32::from_be_bytes(code[base+8..base+12].try_into().unwrap());
                    if high < low { return (0,0,false); }
                    let count = (high as i64) - (low as i64) + 1;
                    let Ok(count) = usize::try_from(count) else { return (0,0,false); };
                    let Some(bytes) = count.checked_mul(4) else { return (0,0,false); };
                    let Some(end) = header_end.checked_add(bytes) else { return (0,0,false); };
                    if end > code.len() { return (0,0,false); }
                    for chunk in code[header_end..end].chunks_exact(4) {
                        let offset = i32::from_be_bytes(chunk.try_into().unwrap());
                        let Some(target) = (pc as i64).checked_add(offset as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                        targets.push(target);
                    }
                    bytes
                } else {
                    let pairs = i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                    if pairs < 0 { return (0,0,false); }
                    let Ok(count) = usize::try_from(pairs) else { return (0,0,false); };
                    let Some(bytes) = count.checked_mul(8) else { return (0,0,false); };
                    let Some(end) = header_end.checked_add(bytes) else { return (0,0,false); };
                    if end > code.len() { return (0,0,false); }
                    let mut previous_key = None;
                    for pair in code[header_end..end].chunks_exact(8) {
                        let key = i32::from_be_bytes(pair[0..4].try_into().unwrap());
                        if previous_key.is_some_and(|previous| key <= previous) { return (0,0,false); }
                        previous_key = Some(key);
                        let offset = i32::from_be_bytes(pair[4..8].try_into().unwrap());
                        let Some(target) = (pc as i64).checked_add(offset as i64).and_then(|v| usize::try_from(v).ok()) else { return (0,0,false); };
                        targets.push(target);
                    }
                    bytes
                };
                let Some(len) = 1usize.checked_add(padding).and_then(|v| v.checked_add(if op == 0xaa { 12 } else { 8 })).and_then(|v| v.checked_add(payload_bytes)) else { return (0,0,false); };
                switch_targets.insert(pc, targets);
                Insn { len, pop:1, push:0, branch:4 }
            }
            0x00 => Insn { len:1,pop:0,push:0,branch:0 },
            0x01..=0x08 | 0x0b..=0x0d => Insn { len:1,pop:0,push:1,branch:0 },
            0x10 => Insn { len:2,pop:0,push:1,branch:0 },
            0x11 => Insn { len:3,pop:0,push:1,branch:0 },
            0x15 | 0x17 | 0x19 => Insn { len:2,pop:0,push:1,branch:0 },
            0x36 | 0x38 | 0x3a => Insn { len:2,pop:1,push:0,branch:0 },
            0x1a..=0x1d | 0x22..=0x25 | 0x2a..=0x2d => Insn { len:1,pop:0,push:1,branch:0 },
            0x3b..=0x3e | 0x43..=0x46 | 0x4b..=0x4e => Insn { len:1,pop:1,push:0,branch:0 },
            0x2e | 0x30 | 0x32..=0x35 => Insn { len:1,pop:2,push:1,branch:0 },
            0x4f | 0x51 | 0x53..=0x56 => Insn { len:1,pop:3,push:0,branch:0 },
            0x57 => Insn { len:1,pop:1,push:0,branch:0 },
            0x59 => Insn { len:1,pop:1,push:2,branch:0 },
            0x5f => Insn { len:1,pop:2,push:2,branch:0 },
            0x60 | 0x62 | 0x64 | 0x66 | 0x68 | 0x6a | 0x6c | 0x6e | 0x70 | 0x72 | 0x78 | 0x7a | 0x7c | 0x7e | 0x80 | 0x82 => Insn { len:1,pop:2,push:1,branch:0 },
            0x74 | 0x76 => Insn { len:1,pop:1,push:1,branch:0 },
            0x84 => Insn { len:3,pop:0,push:0,branch:0 },
            0x86 | 0x8b | 0x91..=0x93 => Insn { len:1,pop:1,push:1,branch:0 },
            0x95 | 0x96 => Insn { len:1,pop:2,push:1,branch:0 },
            0x99..=0x9e | 0xc6 | 0xc7 => Insn { len:3,pop:1,push:0,branch:1 },
            0x9f..=0xa6 => Insn { len:3,pop:2,push:0,branch:1 },
            0xa7 => Insn { len:3,pop:0,push:0,branch:2 },
            0xc8 => Insn { len:5,pop:0,push:0,branch:2 },
            0xb1 => Insn { len:1,pop:0,push:0,branch:3 },
            0xac | 0xae | 0xb0 => Insn { len:1,pop:1,push:0,branch:3 },
            0xb2..=0xb5 => {
                let Some(pool) = pool else { return (0,0,false); };
                let Some((len,pop,push)) = field_instruction_stack_effect(op,code,pc,pool) else { return (0,0,false); };
                Insn { len, pop, push, branch:0 }
            }
            0xb6..=0xb9 | 0xba => {
                let Some(pool) = pool else { return (0,0,false); };
                let Some((len,pop,push)) = invocation_instruction_stack_effect(op,code,pc,pool) else { return (0,0,false); };
                Insn { len, pop, push, branch:0 }
            }
            0xad | 0xaf | 0xa8 | 0xa9 | 0xbb..=0xc5 | 0xc9 => return (0,0,false),
            0x16 | 0x18 | 0x1e..=0x21 | 0x26..=0x29 | 0x2f | 0x31 | 0x37 | 0x39 | 0x3f..=0x42 | 0x47..=0x4a | 0x50 | 0x52 => return (0,0,false),
            _ => return (0,0,false),
        };
        if pc.checked_add(insn.len).is_none_or(|end| end > code.len()) { return (0,0,false); }
        instructions.insert(pc,insn);
        pc += insn.len;
    }
    let mut heights = BTreeMap::<usize,usize>::new();
    let mut pending = vec![0usize];
    heights.insert(0,0);
    let mut maximum=0usize;
    let mut underflows=0usize;
    let mut complete=true;
    // JVM exception handlers begin with exactly one category-1 exception
    // reference on the operand stack. Seed valid handler entries accordingly.
    for &(_, _, handler) in exception_ranges {
        if !instructions.contains_key(&handler) {
            complete=false;
            continue;
        }
        maximum=maximum.max(1);
        match heights.get(&handler) {
            Some(existing) if *existing!=1 => complete=false,
            Some(_) => {},
            None => { heights.insert(handler,1); pending.push(handler); }
        }
    }
    let mut steps=0usize;
    while let Some(at)=pending.pop() {
        steps+=1;
        if steps>instructions.len().saturating_mul(8).max(8) { complete=false; break; }
        let Some(insn)=instructions.get(&at).copied() else { complete=false; continue; };
        let mut height=heights[&at];
        if height<insn.pop { underflows+=1; complete=false; continue; }
        height=height-insn.pop+insn.push;
        maximum=maximum.max(height);
        let mut successors=Vec::new();
        let next=at+insn.len;
        if insn.branch==0 || insn.branch==1 {
            if next<code.len() {
                successors.push(next);
            } else {
                // Reachable fall-through past the end of Code is malformed.
                complete=false;
            }
        }
        if insn.branch==4 {
            if let Some(targets)=switch_targets.get(&at) { successors.extend(targets.iter().copied()); }
            else { complete=false; }
        }
        if insn.branch==1 || insn.branch==2 {
            let offset=if code[at]==0xc8 {
                i32::from_be_bytes(code[at+1..at+5].try_into().unwrap()) as i64
            } else {
                i16::from_be_bytes([code[at+1],code[at+2]]) as i64
            };
            let target=(at as i64).checked_add(offset).and_then(|v|usize::try_from(v).ok());
            if let Some(target)=target { successors.push(target); } else { complete=false; }
        }
        for target in successors {
            if !instructions.contains_key(&target) { complete=false; continue; }
            match heights.get(&target) {
                Some(existing) if *existing!=height => complete=false,
                Some(_) => {},
                None => { heights.insert(target,height); pending.push(target); }
            }
        }
    }
    (maximum,underflows,complete)
}

fn scan_code_invocations(code:&[u8],pool:&[CpItem])->Vec<ClassMethodReference>{
    let mut found=Vec::new();let mut pc=0usize;
    while pc<code.len(){
        let op=code[pc];let mut len=match op{
            0x10|0x12|0x15..=0x19|0x36..=0x3a|0xa9|0xbc=>2,
            0x11|0x13|0x14|0x84|0x99..=0xa8|0xb2..=0xb8|0xbb|0xbd|0xc0|0xc1|0xc6|0xc7=>3,
            0xb9|0xba|0xc8|0xc9=>5,
            0xc5=>4,
            0xaa=>{
                let pad=(4-((pc+1)%4))%4;let base=pc+1+pad;
                if base+12>code.len(){break;}
                let low=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap()) as i64;
                let high=i32::from_be_bytes(code[base+8..base+12].try_into().unwrap()) as i64;
                let entries=high-low+1;
                if entries<=0 {break;}
                let Some(table_bytes)=usize::try_from(entries).ok().and_then(|v|v.checked_mul(4)) else {break;};
                let Some(total)=1usize.checked_add(pad).and_then(|v|v.checked_add(12)).and_then(|v|v.checked_add(table_bytes)) else {break;};
                total
            }
            0xab=>{
                let pad=(4-((pc+1)%4))%4;let base=pc+1+pad;
                if base+8>code.len(){break;}
                let pairs=i32::from_be_bytes(code[base+4..base+8].try_into().unwrap());
                if pairs<0{break;}
                let Some(pair_bytes)=usize::try_from(pairs).ok().and_then(|v|v.checked_mul(8)) else {break;};
                let Some(total)=1usize.checked_add(pad).and_then(|v|v.checked_add(8)).and_then(|v|v.checked_add(pair_bytes)) else {break;};
                total
            }
            0xc4=>{
                if pc+1>=code.len(){break;}
                if code[pc+1]==0x84{6}else{4}
            }
            _=>1
        };
        if op==0xb6||op==0xb7||op==0xb8||op==0xb9||op==0xba{
            if pc+2<code.len(){
                let index=u16::from_be_bytes([code[pc+1],code[pc+2]]);
                if let Some(reference)=resolve_invocation(pool,index){found.push(reference);}
            }
        }
        if len==0||pc.saturating_add(len)>code.len(){break;}
        pc+=len;
    }
    found
}

fn cp_class_name(pool: &[CpItem], index: u16) -> Result<String, String> {
    match pool.get(index as usize) {
        Some(CpItem::Class(name_index)) => cp_utf8(pool, *name_index),
        _ => Err(format!("Invalid CONSTANT_Class index {index}")),
    }
}

/// Extracts structural class metadata and direct symbolic method references.
/// It does not interpret bytecode control flow or prove that references execute.
pub fn inspect_class_structure(bytes: &[u8]) -> Result<ClassStructureReport, String> {
    if bytes.len() < 10 || bytes.get(0..4) != Some(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return Err("Invalid or truncated JVM CLASS header".to_owned());
    }
    let major_version = u16::from_be_bytes([bytes[6], bytes[7]]);
    let cp_count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut pool = vec![CpItem::Empty; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = *bytes.get(pos).ok_or("Truncated constant pool")?;
        pos += 1;
        let item = match tag {
            1 => {
                let len = class_u16(bytes, &mut pos)? as usize;
                let end = pos.checked_add(len).ok_or("UTF8 length overflow")?;
                let data = bytes.get(pos..end).ok_or("Truncated CONSTANT_Utf8")?;
                pos = end;
                CpItem::Utf8(String::from_utf8_lossy(data).into_owned())
            }
            7 => CpItem::Class(class_u16(bytes, &mut pos)?),
            9 | 10 | 11 => {
                let a = class_u16(bytes, &mut pos)?;
                let b = class_u16(bytes, &mut pos)?;
                CpItem::Ref(tag, a, b)
            }
            12 => CpItem::NameAndType(class_u16(bytes, &mut pos)?, class_u16(bytes, &mut pos)?),
            3 | 4 => { pos = pos.checked_add(4).ok_or("Constant offset overflow")?; CpItem::Other }
            5 | 6 => {
                pos = pos.checked_add(8).ok_or("Constant offset overflow")?;
                if pos > bytes.len() { return Err("Truncated wide constant".to_owned()); }
                pool[i] = CpItem::Other;
                i += 1;
                CpItem::Empty
            }
            8 | 16 | 19 | 20 => { class_u16(bytes, &mut pos)?; CpItem::Other }
            15 => { pos = pos.checked_add(3).ok_or("Constant offset overflow")?; CpItem::Other }
            17 => { pos = pos.checked_add(4).ok_or("Constant offset overflow")?; CpItem::Other }
            18 => { let _bootstrap=class_u16(bytes,&mut pos)?; CpItem::InvokeDynamic(class_u16(bytes,&mut pos)?) }
            _ => return Err(format!("Unknown constant-pool tag {tag}")),
        };
        if pos > bytes.len() { return Err("Constant pool exceeds CLASS file".to_owned()); }
        pool[i] = item;
        i += 1;
    }
    let _access_flags = class_u16(bytes, &mut pos)?;
    let this_class = class_u16(bytes, &mut pos)?;
    let super_class = class_u16(bytes, &mut pos)?;
    let class_name = cp_class_name(&pool, this_class)?;
    let super_name = if super_class == 0 { None } else { Some(cp_class_name(&pool, super_class)?) };
    let interface_count = class_u16(bytes, &mut pos)?;
    let mut interfaces = Vec::with_capacity(interface_count as usize);
    for _ in 0..interface_count {
        interfaces.push(cp_class_name(&pool, class_u16(bytes, &mut pos)?)?);
    }
    let fields_count = class_u16(bytes, &mut pos)?;
    let mut fields = Vec::with_capacity(fields_count as usize);
    for _ in 0..fields_count {
        let access_flags = class_u16(bytes, &mut pos)?;
        let name_index = class_u16(bytes, &mut pos)?;
        let descriptor_index = class_u16(bytes, &mut pos)?;
        let attribute_count = class_u16(bytes, &mut pos)?;
        let mut attributes = Vec::with_capacity(attribute_count as usize);
        let mut constant_value_index = None;
        let mut field_signature = None;
        for _ in 0..attribute_count {
            let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
            let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Field attribute offset overflow")?)
                .ok_or("Truncated field attribute length")?;
            let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid field attribute length")?);
            pos += 4;
            let end = pos.checked_add(attribute_length as usize).ok_or("Field attribute length overflow")?;
            if end > bytes.len() { return Err("Field attribute exceeds CLASS file".to_owned()); }
            if attribute_name == "ConstantValue" && attribute_length == 2 {
                constant_value_index = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            } else if attribute_name == "Signature" && attribute_length == 2 {
                let signature_index = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                field_signature = Some(cp_utf8(&pool, signature_index)?);
            }
            attributes.push(attribute_name);
            pos = end;
        }
        fields.push(ClassFieldInfo {
            name: cp_utf8(&pool, name_index)?,
            descriptor: cp_utf8(&pool, descriptor_index)?,
            access_flags,
            attributes,
            constant_value_index,
            signature: field_signature,
        });
    }
    let methods_count = class_u16(bytes, &mut pos)?;
    let mut methods = Vec::with_capacity(methods_count as usize);
    for _ in 0..methods_count {
        let access_flags = class_u16(bytes, &mut pos)?;
        let name_index = class_u16(bytes, &mut pos)?;
        let descriptor_index = class_u16(bytes, &mut pos)?;
        let attribute_count = class_u16(bytes, &mut pos)?;
        let mut attributes = Vec::with_capacity(attribute_count as usize);
        let mut code_attribute_bytes = None;
        let mut method_signature = None;
        let mut declared_exceptions = Vec::new();
        let mut invocations = Vec::new();
        let mut control_flow = None;
        for _ in 0..attribute_count {
            let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
            let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Method attribute offset overflow")?)
                .ok_or("Truncated method attribute length")?;
            let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid method attribute length")?);
            pos += 4;
            let end = pos.checked_add(attribute_length as usize).ok_or("Method attribute length overflow")?;
            if end > bytes.len() { return Err("Method attribute exceeds CLASS file".to_owned()); }
            if attribute_name == "Code" {
                code_attribute_bytes = Some(attribute_length);
                if attribute_length >= 8 {
                    let code_length = u32::from_be_bytes(bytes[pos+4..pos+8].try_into().map_err(|_| "Invalid Code length")?) as usize;
                    let code_start = pos + 8;
                    let code_end = code_start.checked_add(code_length).ok_or("Code length overflow")?;
                    if code_end > end { return Err("Code bytecode exceeds Code attribute".to_owned()); }
                    let code = &bytes[code_start..code_end];
                    invocations = scan_code_invocations(code, &pool);
                    // Parse exception_table before building the CFG so handler
                    // boundaries and exceptional edges participate in blocks.
                    let mut exception_ranges=Vec::new();
                    let mut invalid_catch_entries=0usize;
                    let mut exception_table_complete=true;
                    if code_end.saturating_add(2)<=end {
                        let count=u16::from_be_bytes([bytes[code_end],bytes[code_end+1]]) as usize;
                        let table_start=code_end+2;
                        if let Some(table_bytes)=count.checked_mul(8) {
                            if table_start.checked_add(table_bytes).is_some_and(|v|v<=end) {
                                for entry in 0..count {
                                    let at=table_start+entry*8;
                                    let start=u16::from_be_bytes([bytes[at],bytes[at+1]]) as usize;
                                    let finish=u16::from_be_bytes([bytes[at+2],bytes[at+3]]) as usize;
                                    let handler=u16::from_be_bytes([bytes[at+4],bytes[at+5]]) as usize;
                                    let catch_type=u16::from_be_bytes([bytes[at+6],bytes[at+7]]);
                                    if catch_type==0 || matches!(pool.get(catch_type as usize),Some(CpItem::Class(_))) {
                                        exception_ranges.push((start,finish,handler));
                                    } else { invalid_catch_entries+=1; }
                                }
                            } else { exception_table_complete=false; }
                        } else { exception_table_complete=false; }
                    } else { exception_table_complete=false; }
                    let mut cfg=analyze_jvm_control_flow_with_pool(code,&exception_ranges,Some(&pool));
                    cfg.exception_handler_count=exception_ranges.len()+invalid_catch_entries;
                    cfg.invalid_exception_ranges+=invalid_catch_entries;
                    cfg.complete &= exception_table_complete;
                    control_flow=Some(cfg);
                }
            }
            if attribute_name == "Signature" && attribute_length == 2 {
                let signature_index = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                method_signature = Some(cp_utf8(&pool, signature_index)?);
            } else if attribute_name == "Exceptions" && attribute_length >= 2 {
                let count = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if 2usize.saturating_add(count.saturating_mul(2)) == attribute_length as usize {
                    for exception_index in 0..count {
                        let at = pos + 2 + exception_index * 2;
                        let class_index = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
                        declared_exceptions.push(cp_class_name(&pool, class_index)?);
                    }
                }
            }
            attributes.push(attribute_name);
            pos = end;
        }
        methods.push(ClassMethodInfo {
            name: cp_utf8(&pool, name_index)?,
            descriptor: cp_utf8(&pool, descriptor_index)?,
            access_flags,
            attributes,
            code_attribute_bytes,
            signature: method_signature,
            declared_exceptions,
            invocations,
            control_flow,
        });
    }
    let class_attribute_count = class_u16(bytes, &mut pos)?;
    let mut class_attributes = Vec::with_capacity(class_attribute_count as usize);
    for _ in 0..class_attribute_count {
        let attribute_name = cp_utf8(&pool, class_u16(bytes, &mut pos)?)?;
        let length_bytes = bytes.get(pos..pos.checked_add(4).ok_or("Class attribute offset overflow")?)
            .ok_or("Truncated class attribute length")?;
        let attribute_length = u32::from_be_bytes(length_bytes.try_into().map_err(|_| "Invalid class attribute length")?);
        pos += 4;
        let end = pos.checked_add(attribute_length as usize).ok_or("Class attribute length overflow")?;
        if end > bytes.len() { return Err("Class attribute exceeds CLASS file".to_owned()); }
        class_attributes.push(attribute_name);
        pos = end;
    }
    if pos != bytes.len() { return Err("Unexpected trailing bytes after CLASS attributes".to_owned()); }
    let mut method_references = Vec::new();
    for item in pool.iter() {
        if let CpItem::Ref(tag, class_index, nat_index) = item {
            let owner = cp_class_name(&pool, *class_index)?;
            if let Some(CpItem::NameAndType(name_index, desc_index)) = pool.get(*nat_index as usize) {
                method_references.push(ClassMethodReference {
                    owner,
                    name: cp_utf8(&pool, *name_index)?,
                    descriptor: cp_utf8(&pool, *desc_index)?,
                    kind: match tag { 10 => "method", 11 => "interface_method", _ => "field" }.to_owned(),
                });
            }
        }
    }
    Ok(ClassStructureReport {
        class_name, super_name, interfaces, method_references, fields, methods, fields_count, methods_count,
        class_attributes, major_version,
        limitations: vec![
            "Method-level invocation references are decoded from JVM Code instructions; control-flow execution is not evaluated.".to_owned(),
            "Only direct invoke instructions are linked; reflection, bootstrap behavior and runtime-generated calls may remain unresolved.".to_owned(),
            "Dynamic invocation targets and runtime-generated calls may not be resolved.".to_owned(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;




    #[test]
    fn reads_bounded_dotnet_metadata_root_and_stream_names() {
        let mut bytes = vec![0u8; 0x400];
        let section = PeSection {
            name: ".text".to_owned(), virtual_size: 0x300, virtual_address: 0x1000,
            raw_size: 0x200, raw_pointer: 0x200, characteristics: 0,
        };
        // CLR header points to the metadata root inside the same mapped section.
        bytes[0x208..0x20c].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(b"BSJB");
        bytes[0x30c..0x310].copy_from_slice(&4u32.to_le_bytes());
        bytes[0x310..0x314].copy_from_slice(b"v4\0\0");
        bytes[0x316..0x318].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x318..0x31c].copy_from_slice(&0x30u32.to_le_bytes());
        bytes[0x31c..0x320].copy_from_slice(&4u32.to_le_bytes());
        bytes[0x320..0x324].copy_from_slice(b"#~\0\0");
        let (version, streams, module_name, types) = inspect_dotnet_metadata(&bytes, &[section], Some(0x1000));
        assert_eq!(version.as_deref(), Some("v4"));
        assert_eq!(streams, vec!["#~".to_owned()]);
        assert_eq!(module_name, None);
        assert!(types.is_empty());
    }

    #[test]
    fn reads_tiny_and_fat_dotnet_method_body_sizes() {
        let section = PeSection {
            name: ".text".to_owned(), virtual_size: 0x100, virtual_address: 0x2000,
            raw_size: 0x100, raw_pointer: 0x20, characteristics: 0,
        };
        let mut image = vec![0u8; 0x120];
        image[0x20] = (2 << 2) | 0x2; // tiny header: two IL bytes
        assert_eq!(read_dotnet_method_body_size(&image, &[section.clone()], 0x2000), Some(2));
        image[0x21..0x26].copy_from_slice(&[0x16, 0x2A, 0x00, 0x00, 0x00]);
        assert_eq!(read_dotnet_method_il_prefix(&image, &[section.clone()], 0x2000).as_deref(), Some("16 2A"));
        assert_eq!(decode_dotnet_il_prefix(&image, &[section.clone()], 0x2000, &[], &[]).unwrap(), vec!["IL_0000: ldc.i4.0", "IL_0001: ret"]);
        // A MethodDef token operand should resolve to the bounded metadata name.
        image[0x40] = (6 << 2) | 0x2;
        image[0x41..0x47].copy_from_slice(&[0x28, 0x01, 0x00, 0x00, 0x06, 0x2A]);
        let names = vec![None, Some("TargetMethod".to_owned())];
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2020, &names, &[]).unwrap(),
            vec!["IL_0000: call 0x06000001 (TargetMethod)", "IL_0005: ret"]
        );
        // A MemberRef token should resolve through the bounded MemberRef name table.
        image[0x60] = (6 << 2) | 0x2;
        image[0x61..0x67].copy_from_slice(&[0x6F, 0x01, 0x00, 0x00, 0x0A, 0x2A]);
        let member_refs = vec![None, Some("ExternalCall".to_owned())];
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2040, &[], &member_refs).unwrap(),
            vec!["IL_0000: callvirt 0x0A000001 (ExternalCall)", "IL_0005: ret"]
        );
        // Common arithmetic and short conditional-branch opcodes retain instruction boundaries.
        image[0x80] = (7 << 2) | 0x2;
        image[0x81..0x88].copy_from_slice(&[0x1F, 0x07, 0x17, 0x58, 0x2D, 0x00, 0x2A]);
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2060, &[], &[]).unwrap(),
            vec![
                "IL_0000: ldc.i4.s 07", "IL_0002: ldc.i4.1", "IL_0003: add",
                "IL_0004: brtrue.s 00", "IL_0006: ret"
            ]
        );
        // Two-byte prefixes consume their metadata token before decoding the next instruction.
        image[0x90] = (7 << 2) | 0x2;
        image[0x91..0x98].copy_from_slice(&[0xFE, 0x16, 0x01, 0x00, 0x00, 0x01, 0x2A]);
        assert_eq!(
            decode_dotnet_il_prefix(&image, &[section.clone()], 0x2070, &[], &[]).unwrap(),
            vec!["IL_0000: constrained. 01000001", "IL_0006: ret"]
        );
        image[0x30..0x32].copy_from_slice(&(3u16 << 12 | 0x3).to_le_bytes());
        image[0x34..0x38].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(read_dotnet_method_body_size(&image, &[section.clone()], 0x2010), Some(7));
        image[0x34..0x38].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        assert_eq!(read_dotnet_method_body_size(&image, &[section], 0x2010), None);
    }

    #[test]
    fn extracts_dotnet_type_and_method_names_from_metadata_tables() {
        let mut strings = vec![0u8];
        let module_name = strings.len(); strings.extend_from_slice(b"Sample.dll\0");
        let namespace = strings.len(); strings.extend_from_slice(b"Demo\0");
        let type_name = strings.len(); strings.extend_from_slice(b"Widget\0");
        let method_name = strings.len(); strings.extend_from_slice(b"Start\0");
        let mut tables = vec![0u8; 24];
        tables[4] = 2; // metadata tables major version
        tables[8..16].copy_from_slice(&((1u64 << 0) | (1u64 << 2) | (1u64 << 6)).to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes()); // Module rows
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeDef rows
        tables.extend_from_slice(&1u32.to_le_bytes()); // MethodDef rows
        // Module: Generation, Name, Mvid, EncId, EncBaseId
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(module_name as u16).to_le_bytes());
        tables.extend_from_slice(&[0u8; 6]);
        // TypeDef: Flags, Name, Namespace, Extends, FieldList, MethodList
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&(type_name as u16).to_le_bytes());
        tables.extend_from_slice(&(namespace as u16).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        // MethodDef: RVA, ImplFlags, Flags, Name, Signature, ParamList
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(method_name as u16).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        let types = parse_dotnet_type_rows(&tables, &strings, &[], &[]);
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].namespace, "Demo");
        assert_eq!(types[0].name, "Widget");
        assert_eq!(types[0].methods, vec!["Start"]);
        assert_eq!(types[0].method_rvas, vec![0]);
        assert_eq!(types[0].method_il_sizes, vec![None]);
        assert_eq!(types[0].method_il_prefixes, vec![None]);
        assert_eq!(types[0].method_il_instructions, vec![None]);
    }

    #[test]
    fn decodes_modified_utf8_class_names() {
        let decoded=decode_modified_utf8(&[0xC0,0x80,0xED,0xA0,0xBD,0xED,0xB8,0x80]);
        assert_eq!(decoded,"\0😀");
    }

    #[test]
    fn creates_recovered_gradle_project_from_decompiled_sources_and_assets() {
        let root=tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled_best/demo")).unwrap();
        fs::create_dir_all(root.path().join("assets")).unwrap();
        fs::create_dir_all(root.path().join("res/values")).unwrap();
        fs::write(root.path().join("decompiled_best/demo/Demo.java"),"package demo; class Demo {}").unwrap();
        fs::write(root.path().join("assets/icon.png"),b"png").unwrap();
        fs::write(root.path().join("res/values/strings.xml"),"<resources/>").unwrap();
        fs::write(root.path().join("library.jar"),b"jar").unwrap();
        let result=create_recovered_project(root.path()).unwrap();
        assert_eq!(result["java_files"],1);
        assert!(root.path().join("recovered_project/app/src/main/java/demo/Demo.java").is_file());
        assert!(root.path().join("recovered_project/app/src/main/assets/icon.png").is_file());
        assert!(root.path().join("recovered_project/recovered_payload/res/values/strings.xml").is_file());
        assert!(root.path().join("recovery_report.txt").is_file());
    }

    #[test]
    fn compares_decompiler_outputs_and_selects_highest_scoring_java() {
        let root=tempfile::tempdir().unwrap();
        for dir in ["decompiled","decompiled_vineflower","decompiled_procyon"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        fs::write(root.path().join("decompiled/Demo.java"),"class Demo {}").unwrap();
        fs::write(root.path().join("decompiled_vineflower/Demo.java"),"package demo;\npublic class Demo {\n void run() {}\n}").unwrap();
        fs::write(root.path().join("decompiled_procyon/Demo.java"),"decompilation failed").unwrap();
        let summary=compare_decompiler_outputs(root.path()).unwrap();
        assert_eq!(summary["best_count"],1);
        let best=fs::read_to_string(root.path().join("decompiled_best/Demo.java")).unwrap();
        assert!(best.contains("package demo;"));
        assert!(root.path().join("engine_comparison.csv").is_file());
    }

    #[test]
    fn copies_decompiler_fallback_only_from_known_output_roots(){
        let root=tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled_vineflower/pkg")).unwrap();
        fs::write(root.path().join("decompiled_vineflower/pkg/Fallback.java"),"class Fallback {}").unwrap();
        assert_eq!(copy_decompiler_fallback(root.path(),"pkg/Fallback.java").unwrap(),"pkg/Fallback.java");
        assert!(root.path().join("decompiled_procyon/pkg/Fallback.java").is_file());
        assert!(copy_decompiler_fallback(root.path(),"../outside.java").is_err());
    }

    #[test]
    fn writes_decompiler_java_with_safe_package_and_engine_paths(){
        let root=tempfile::tempdir().unwrap();
        let relative=write_decompiler_java(root.path(),"cfr","pkg/Demo","package sample.test;\npublic class Demo {}").unwrap();
        assert_eq!(relative,"sample/test/Demo.java");
        assert!(root.path().join("decompiled/sample/test/Demo.java").is_file());
        let dotted=write_decompiler_java(root.path(),"cfr","sample.pkg.Dotted","class Dotted {}").unwrap();
        assert_eq!(dotted,"sample/pkg/Dotted.java");
        assert!(write_decompiler_java(root.path(),"unknown","Demo","class Demo {}").is_err());
    }

    #[test]
    fn creates_procyon_class_index_with_only_class_entries(){
        let root=tempfile::tempdir().unwrap();
        let source=root.path().join("input");fs::create_dir_all(source.join("pkg")).unwrap();
        fs::write(source.join("pkg/Test.class"),[0xCA,0xFE,0xBA,0xBE]).unwrap();
        fs::write(source.join("readme.txt"),"not indexed").unwrap();
        let output=root.path().join("index.jar");
        let (count,bytes)=create_class_index_jar(&source,&output).unwrap();
        assert_eq!(count,1);assert_eq!(bytes,4);
        let mut archive=zip::ZipArchive::new(File::open(output).unwrap()).unwrap();
        assert_eq!(archive.len(),1);assert_eq!(archive.by_index(0).unwrap().name(),"pkg/Test.class");
    }

    #[test]
    fn writes_combined_protection_report_in_rust(){
        let root=tempfile::tempdir().unwrap();
        let report=ProtectionScanReport{
            classes_scanned:3,classes_with_parse_errors:1,
            indicators:vec![ProtectionIndicator{category:"reflection_dynamic_calls".to_owned(),matching_classes:2,matched_strings:vec!["java/lang/reflect".to_owned()]}],
            limitations:vec!["heuristic only".to_owned()],
        };
        let mut families=BTreeMap::new();families.insert("network".to_owned(),4);
        let graph=ClassGraphSummary{
            classes_parsed:3,classes_with_errors:1,methods:12,invocation_sites:8,
            internal_method_links:3,unresolved_method_links:5,entry_point_candidates:1,
            method_index_truncated:false,api_families:families,
            methods_with_code:0,methods_with_incomplete_cfg:0,total_basic_blocks:0,
            total_branches:0,total_conditional_branches:0,total_switches:0,invalid_branch_targets:0,
            total_exception_handlers:0,valid_exception_handlers:0,invalid_exception_ranges:0,total_exception_edges:0,
            methods_with_complete_stack_analysis:0,total_stack_underflows:0,max_observed_stack_height:0,
        };
        write_combined_protection_report(root.path(),&report,&graph).unwrap();
        let output=fs::read_to_string(root.path().join("protection_analysis_report.txt")).unwrap();
        assert!(output.contains("CLASS разобрано: 3"));
        assert!(output.contains("reflection_dynamic_calls: 2 классов"));
        assert!(output.contains("network: 4"));
        assert!(output.contains("JVM CONTROL-FLOW COVERAGE"));
        assert!(output.contains("\nJVM STACK-HEIGHT CHECK"));
        assert!(!output.contains("\\nJVM STACK-HEIGHT CHECK"));
        assert!(output.contains("Консервативных exception edges: 0"));
        assert!(output.contains("heuristic only"));
        assert!(output.contains("\nJVM STACK-HEIGHT CHECK"));
        assert!(!output.contains("\\nJVM STACK-HEIGHT CHECK"));
    }

    #[test]
    fn reads_class_bytes_with_magic_and_size_bounds(){
        let root=tempfile::tempdir().unwrap();
        let path=root.path().join("Sample.class");
        fs::write(&path,[0xCA,0xFE,0xBA,0xBE,0,0,0,52,0,1]).unwrap();
        assert_eq!(read_class_bytes_bounded(&path).unwrap().len(),10);
        let invalid=root.path().join("invalid.class");fs::write(&invalid,b"not class").unwrap();
        assert!(read_class_bytes_bounded(&invalid).is_err());
    }

    #[test]
    fn creates_valid_minimal_vineflower_sentinel_class() {
        let bytes=minimal_sentinel_class_bytes();
        let parsed=inspect_class_structure(&bytes).unwrap();
        assert_eq!(parsed.class_name,"bebebe/internal/MissingClassSentinel");
        assert_eq!(parsed.super_name.as_deref(),Some("java/lang/Object"));
    }

    #[test]
    fn builds_bounded_jvm_basic_blocks_for_conditional_and_goto_branches() {
        // iconst_0; ifeq +4; return; goto +3; return; return
        let code = [0x03, 0x99, 0x00, 0x04, 0xb1, 0xa7, 0x00, 0x03, 0xb1, 0xb1];
        let cfg = analyze_jvm_control_flow(&code);
        assert!(cfg.complete);
        assert_eq!(cfg.instruction_count, 6);
        assert_eq!(cfg.branch_count, 2);
        assert_eq!(cfg.conditional_branch_count, 1);
        // Leaders include the unreachable instruction following the second return.
        assert_eq!(cfg.basic_block_count, 5);
        assert_eq!(cfg.invalid_branch_targets, 0);
        assert_eq!(cfg.exception_handler_count, 0);
        assert_eq!(cfg.valid_exception_handlers, 0);
    }

    #[test]
    fn checks_linear_jvm_stack_height_and_underflow() {
        let valid = analyze_jvm_control_flow(&[0x04, 0x05, 0x60, 0x57, 0xb1]);
        assert!(valid.stack_analysis_complete);
        assert_eq!(valid.max_stack_height, 2);
        assert_eq!(valid.stack_underflow_count, 0);

        let invalid = analyze_jvm_control_flow(&[0x57, 0xb1]);
        assert!(!invalid.stack_analysis_complete);
        assert_eq!(invalid.stack_underflow_count, 1);

        // Reachable fall-through at the end of Code is not a valid method exit.
        let fallthrough = analyze_jvm_control_flow(&[0x00]);
        assert!(!fallthrough.stack_analysis_complete);
        // Conditional branch has a valid backward target but no fall-through instruction.
        let conditional_fallthrough = analyze_jvm_control_flow(&[0x03, 0x99, 0xff, 0xff]);
        assert!(!conditional_fallthrough.stack_analysis_complete);

        // Both conditional successors reach returns with the same stack height.
        let branched = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x04, 0x00, 0xb1, 0xb1]);
        assert!(branched.stack_analysis_complete);
        assert_eq!(branched.stack_underflow_count, 0);

        // The two paths reach the same return with different stack heights.
        let merge_conflict = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x07, 0x04, 0xa7, 0x00, 0x03, 0xb1]);
        assert!(!merge_conflict.stack_analysis_complete);
        let category_two = analyze_jvm_control_flow(&[0x09, 0x58, 0xb1]);
        assert!(!category_two.stack_analysis_complete);

        // iconst_1; istore_0; iload_0; iconst_2; iadd; ireturn
        let locals = analyze_jvm_control_flow(&[0x04, 0x3b, 0x1a, 0x05, 0x60, 0xac]);
        assert!(locals.stack_analysis_complete);
        assert_eq!(locals.max_stack_height, 2);
        assert_eq!(locals.stack_underflow_count, 0);

        // iconst_0; iconst_1; iaload; ireturn
        let array = analyze_jvm_control_flow(&[0x03, 0x04, 0x2e, 0xac]);
        assert!(array.stack_analysis_complete);
        assert_eq!(array.max_stack_height, 2);
        assert_eq!(array.stack_underflow_count, 0);

        // Both tableswitch outcomes reach the same return with an empty stack.
        let tableswitch = analyze_jvm_control_flow(&[
            0x03, 0xaa, 0, 0,
            0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 19,
            0xb1,
        ]);
        assert!(tableswitch.stack_analysis_complete);
        assert_eq!(tableswitch.max_stack_height, 1);

        // lookupswitch default and key target both reach the same return.
        let lookupswitch = analyze_jvm_control_flow(&[
            0x03, 0xab, 0, 0,
            0, 0, 0, 19, 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 19,
            0xb1,
        ]);
        assert!(lookupswitch.stack_analysis_complete);
        assert_eq!(lookupswitch.max_stack_height, 1);

        let malformed_switch = analyze_jvm_control_flow(&[0x03, 0xaa, 0, 0, 0, 0, 0, 0, 20]);
        assert!(!malformed_switch.stack_analysis_complete);
    }

    #[test]
    fn flags_invalid_jvm_branch_targets_without_panicking() {
        let cfg = analyze_jvm_control_flow(&[0xa7, 0x7f, 0xff]);
        assert!(cfg.complete);
        assert_eq!(cfg.invalid_branch_targets, 1);

        // A branch into the operand byte of its own instruction is invalid.
        let operand_target = analyze_jvm_control_flow(&[0x03, 0x99, 0x00, 0x02, 0xb1]);
        assert_eq!(operand_target.invalid_branch_targets, 1);
        assert!(!operand_target.stack_analysis_complete);
    }

    #[test]
    fn adds_exception_handler_blocks_and_edges_only_at_instruction_boundaries() {
        // nop; nop; return; handler: return
        let code=[0x00,0x00,0xb1,0x4b,0xb1];
        let cfg=analyze_jvm_control_flow_with_exceptions(&code,&[(0,2,3)]);
        assert!(cfg.complete);
        assert_eq!(cfg.exception_handler_count,1);
        assert_eq!(cfg.valid_exception_handlers,1);
        assert_eq!(cfg.invalid_exception_ranges,0);
        assert_eq!(cfg.exception_edge_count,1);
        assert_eq!(cfg.basic_block_count,3);
        assert!(cfg.stack_analysis_complete);
        assert_eq!(cfg.max_stack_height,1);
        assert_eq!(cfg.stack_underflow_count,0);

        let invalid=analyze_jvm_control_flow_with_exceptions(&[0x10,0x01,0x00,0xb1],&[(1,3,3)]);
        assert_eq!(invalid.valid_exception_handlers,0);
        assert_eq!(invalid.invalid_exception_ranges,1);
        assert_eq!(invalid.exception_edge_count,0);
    }

    #[test]
    fn decodes_method_invocations_from_bytecode() {
        let pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        let calls=scan_code_invocations(&[0xb8,0x00,0x01,0xb1],&pool);
        assert_eq!(calls.len(),1);
        assert_eq!(calls[0].owner,"sample/Target");
        assert_eq!(calls[0].name,"run");
    }

    #[test]
    fn accounts_for_resolved_jvm_invocation_stack_effects() {
        assert_eq!(method_descriptor_stack_effect("(IJLjava/lang/Object;[I)D", false), Some((5,2)));
        assert_eq!(method_descriptor_stack_effect("()V", true), Some((1,0)));
        assert_eq!(method_descriptor_stack_effect("([[[I)Ljava/lang/String;", false), Some((1,1)));
        assert_eq!(method_descriptor_stack_effect("(V)I", false), None);
        assert_eq!(method_descriptor_stack_effect("([V)V", false), None);
        assert_eq!(method_descriptor_stack_effect("(I)Vx", false), None);

        assert_eq!(field_descriptor_slots("J"), Some(2));
        assert_eq!(field_descriptor_slots("[[Ljava/lang/String;"), Some(1));
        assert_eq!(field_descriptor_slots("V"), None);
        assert_eq!(field_descriptor_slots("[V"), None);
        assert_eq!(field_descriptor_slots("L;"), None);

        let field_pool=vec![
            CpItem::Empty,
            CpItem::Ref(9,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("counter".to_owned()),
            CpItem::Utf8("I".to_owned())
        ];
        // getstatic #1; pop; return
        let getstatic=analyze_jvm_control_flow_with_pool(&[0xb2,0x00,0x01,0x57,0xb1],&[],Some(&field_pool));
        assert!(getstatic.stack_analysis_complete);
        assert_eq!(getstatic.max_stack_height,1);
        // aconst_null; getfield #1; ireturn
        let getfield=analyze_jvm_control_flow_with_pool(&[0x01,0xb4,0x00,0x01,0xac],&[],Some(&field_pool));
        assert!(getfield.stack_analysis_complete);
        assert_eq!(getfield.max_stack_height,1);
        // aconst_null; iconst_1; putfield #1; return
        let putfield=analyze_jvm_control_flow_with_pool(&[0x01,0x04,0xb5,0x00,0x01,0xb1],&[],Some(&field_pool));
        assert!(putfield.stack_analysis_complete);
        assert_eq!(putfield.max_stack_height,2);
        // iconst_1; putstatic #1; return
        let putstatic=analyze_jvm_control_flow_with_pool(&[0x04,0xb3,0x00,0x01,0xb1],&[],Some(&field_pool));
        assert!(putstatic.stack_analysis_complete);

        let pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("sum".to_owned()),
            CpItem::Utf8("(II)I".to_owned())
        ];
        // iconst_1; iconst_2; invokestatic #1; ireturn
        let static_call=analyze_jvm_control_flow_with_pool(&[0x04,0x05,0xb8,0x00,0x01,0xac],&[],Some(&pool));
        assert!(static_call.stack_analysis_complete);
        assert_eq!(static_call.max_stack_height,2);
        assert_eq!(static_call.stack_underflow_count,0);

        let instance_pool=vec![
            CpItem::Empty,
            CpItem::Ref(10,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        // aconst_null; invokevirtual #1; return
        let virtual_call=analyze_jvm_control_flow_with_pool(&[0x01,0xb6,0x00,0x01,0xb1],&[],Some(&instance_pool));
        assert!(virtual_call.stack_analysis_complete);
        assert_eq!(virtual_call.max_stack_height,1);
        assert_eq!(virtual_call.stack_underflow_count,0);

        // Without a constant pool, invocation stack effects remain unknown.
        let unresolved=analyze_jvm_control_flow(&[0x01,0xb8,0x00,0x01,0xb1]);
        assert!(!unresolved.stack_analysis_complete);

        let interface_pool=vec![
            CpItem::Empty,
            CpItem::Ref(11,2,3),
            CpItem::Class(4),
            CpItem::NameAndType(5,6),
            CpItem::Utf8("sample/Target".to_owned()),
            CpItem::Utf8("run".to_owned()),
            CpItem::Utf8("(I)V".to_owned())
        ];
        // aconst_null; iconst_1; invokeinterface #1, count=2, zero=0; return
        let interface_call=analyze_jvm_control_flow_with_pool(&[0x01,0x04,0xb9,0x00,0x01,0x02,0x00,0xb1],&[],Some(&interface_pool));
        assert!(interface_call.stack_analysis_complete);
        assert_eq!(interface_call.max_stack_height,2);

        let dynamic_pool=vec![
            CpItem::Empty,
            CpItem::InvokeDynamic(2),
            CpItem::NameAndType(3,4),
            CpItem::Utf8("bootstrapCall".to_owned()),
            CpItem::Utf8("()V".to_owned())
        ];
        // invokedynamic #1 with the two required zero bytes; return
        let dynamic_call=analyze_jvm_control_flow_with_pool(&[0xba,0x00,0x01,0x00,0x00,0xb1],&[],Some(&dynamic_pool));
        assert!(dynamic_call.stack_analysis_complete);

        let malformed_dynamic=analyze_jvm_control_flow_with_pool(&[0xba,0x00,0x01,0x01,0x00,0xb1],&[],Some(&dynamic_pool));
        assert!(!malformed_dynamic.stack_analysis_complete);
    }

    #[test]
    fn parses_class_structure_and_superclass() {
        let mut b = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,5];
        b.extend_from_slice(&[1,0,4,b'T',b'e',b's',b't']);
        b.extend_from_slice(&[7,0,1]);
        b.extend_from_slice(&[1,0,16]);
        b.extend_from_slice(b"java/lang/Object");
        b.extend_from_slice(&[7,0,3]);
        b.extend_from_slice(&[0,0x21,0,2,0,4,0,0,0,0,0,0,0,0]);
        let report = inspect_class_structure(&b).unwrap();
        assert_eq!(report.class_name, "Test");
        assert_eq!(report.super_name.as_deref(), Some("java/lang/Object"));
        assert_eq!(report.methods_count, 0);
        assert!(report.method_references.is_empty());
    }

    #[test]
    fn parses_method_signatures_and_attribute_metadata() {
        let mut b = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,16];
        b.extend_from_slice(&[1,0,4,b'T',b'e',b's',b't']);
        b.extend_from_slice(&[7,0,1]);
        b.extend_from_slice(&[1,0,16]);
        b.extend_from_slice(b"java/lang/Object");
        b.extend_from_slice(&[7,0,3]);
        b.extend_from_slice(&[1,0,3,b'r',b'u',b'n']);
        b.extend_from_slice(&[1,0,3,b'(',b')',b'V']);
        b.extend_from_slice(&[1,0,4,b'C',b'o',b'd',b'e']);
        b.extend_from_slice(&[1,0,5,b'v',b'a',b'l',b'u',b'e']);
        b.extend_from_slice(&[1,0,1,b'I']);
        b.extend_from_slice(&[1,0,9,b'S',b'i',b'g',b'n',b'a',b't',b'u',b'r',b'e']);
        b.extend_from_slice(&[1,0,19]);
        b.extend_from_slice(b"Ljava/lang/Integer;");
        b.extend_from_slice(&[1,0,10,b'E',b'x',b'c',b'e',b'p',b't',b'i',b'o',b'n',b's']);
        b.extend_from_slice(&[1,0,19]);
        b.extend_from_slice(b"java/lang/Exception");
        b.extend_from_slice(&[7,0,13]);
        b.extend_from_slice(&[1,0,21]);
        b.extend_from_slice(b"()Ljava/lang/Integer;");
        b.extend_from_slice(&[0,0x21,0,2,0,4,0,0,0,1]);
        b.extend_from_slice(&[0,1,0,8,0,9,0,1,0,10,0,0,0,2,0,11]);
        b.extend_from_slice(&[0,1,0,1,0,5,0,6,0,3]);
        b.extend_from_slice(&[0,7,0,0,0,1,0xB1]);
        b.extend_from_slice(&[0,10,0,0,0,2,0,15]);
        b.extend_from_slice(&[0,12,0,0,0,4,0,1,0,14]);
        b.extend_from_slice(&[0,0]);
        let report = inspect_class_structure(&b).unwrap();
        assert_eq!(report.fields.len(), 1);
        assert_eq!(report.fields[0].name, "value");
        assert_eq!(report.fields[0].descriptor, "I");
        assert_eq!(report.fields[0].signature.as_deref(), Some("Ljava/lang/Integer;"));
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.methods[0].name, "run");
        assert_eq!(report.methods[0].descriptor, "()V");
        assert_eq!(report.methods[0].attributes, vec!["Code", "Signature", "Exceptions"]);
        assert_eq!(report.methods[0].code_attribute_bytes, Some(1));
        assert_eq!(report.methods[0].signature.as_deref(), Some("()Ljava/lang/Integer;"));
        assert_eq!(report.methods[0].declared_exceptions, vec!["java/lang/Exception"]);
    }


    #[test]
    fn scans_protection_indicators_from_extracted_class_directory() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("classes")).unwrap();
        let mut bytes = vec![0xCA,0xFE,0xBA,0xBE,0,0,0,61,0,2,1,0,24];
        bytes.extend_from_slice(b"java/lang/reflect/Method");
        fs::write(root.path().join("classes/Sample.class"), bytes).unwrap();
        let report = scan_class_directory_protection(root.path()).unwrap();
        assert_eq!(report.classes_scanned, 1);
        assert!(report.indicators.iter().any(|v| v.category == "reflection_dynamic_calls" && v.matching_classes == 1));
        assert!(root.path().join("protection_rust_report.txt").is_file());
    }

    #[test]
    fn creates_module_inventory_reports_from_json_and_java() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("decompiled/example")).unwrap();
        fs::write(root.path().join("catalog.json"), r#"{"modules":[{"name":"AuraModule","category":"Combat","premium":true}]}"#).unwrap();
        fs::write(root.path().join("decompiled/example/AuraModule.java"), "class AuraModule { void run() {} }").unwrap();
        fs::write(root.path().join("decompiled/example/Speed.java"), "class Speed {}").unwrap();
        let summary = analyze_module_inventory(root.path()).unwrap();
        assert_eq!(summary.catalog_items, 1);
        assert_eq!(summary.matched_by_path, 1);
        assert_eq!(summary.heuristic_categories.get("Movement").unwrap().len(), 1);
        assert!(root.path().join("module_inventory.csv").is_file());
        assert!(root.path().join("module_inventory.html").is_file());
        assert!(root.path().join("module_categories_report.txt").is_file());
    }

    #[test]
    fn parses_jar_manifest_attributes_and_continuations() {
        let manifest = parse_jar_manifest("Manifest-Version: 1.0\r\nMain-Class: example.Main\r\nLong-Value: first\r\n second\r\n\r\nName: ignored\r\n");
        assert_eq!(manifest.main_attributes.get("main-class").unwrap(), "example.Main");
        assert_eq!(manifest.main_attributes.get("long-value").unwrap(), "firstsecond");
        assert!(!manifest.main_attributes.contains_key("name"));
    }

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
    fn extracts_only_safe_allowlisted_resources_from_zip() {
        use std::io::Cursor;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("assets/icon.png", options).unwrap();
            writer.write_all(b"image-data").unwrap();
            writer.start_file("classes.dex", options).unwrap();
            writer.write_all(b"dex-data").unwrap();
            writer.start_file("../escape.png", options).unwrap();
            writer.write_all(b"outside").unwrap();
            writer.finish().unwrap();
        }
        let temp = tempfile::tempdir().unwrap();
        let count = extract_resources(Cursor::new(cursor.into_inner()), temp.path()).unwrap();
        assert_eq!(count, 1);
        assert_eq!(fs::read(temp.path().join("assets/icon.png")).unwrap(), b"image-data");
        assert!(!temp.path().join("classes.dex").exists());
        assert!(!temp.path().parent().unwrap().join("escape.png").exists());
    }

    #[test]
    fn rejects_zip_output_inside_resource_source() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("icon.png"), b"png").unwrap();
        let output = source.path().join("export.zip");
        let error = create_resource_zip(source.path(), &output).unwrap_err();
        assert!(error.contains("outside the resource source directory"));
        assert!(!output.exists());
    }

    #[test]
    fn compares_directories_and_generates_statistics_and_dependency_reports() {
        let a=tempfile::tempdir().unwrap(); let b=tempfile::tempdir().unwrap(); let out=tempfile::tempdir().unwrap();
        fs::create_dir_all(a.path().join("pkg")).unwrap(); fs::create_dir_all(b.path().join("pkg")).unwrap();
        fs::write(a.path().join("pkg/A.class"),b"old").unwrap();
        fs::write(b.path().join("pkg/A.class"),b"new").unwrap();
        fs::write(b.path().join("pkg/B.class"),b"added").unwrap();
        fs::write(b.path().join("Sample.java"),"package demo;\nclass Sample { void run() {} }").unwrap();
        let cmp=compare_directories(a.path(),b.path(),out.path()).unwrap();
        assert_eq!(cmp.added,2); assert_eq!(cmp.changed,1);
        let stats=analyze_directory_reports(b.path()).unwrap();
        assert_eq!(stats.class_files,2);
        assert!(b.path().join("statistics_report.txt").is_file());
        assert!(b.path().join("dependency_report.txt").is_file());
        assert_eq!(search_directory_text(b.path(),"Sample").unwrap().len(),1);
        assert_eq!(list_directory_files(b.path(),"class").unwrap().len(),2);
    }

    #[test]
    fn lists_multiple_extensions_in_one_traversal() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("A.CLASS"), b"class").unwrap();
        fs::write(root.path().join("lib.jar"), b"jar").unwrap();
        fs::write(root.path().join("readme.txt"), b"text").unwrap();
        let found = list_directory_files(root.path(), "class, jar").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|path| path.eq_ignore_ascii_case("A.CLASS")));
        assert!(found.iter().any(|path| path == "lib.jar"));
    }

    #[test]
    fn extracts_archive_entries_with_path_traversal_rejected() {
        let mut writer=zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options=zip::write::SimpleFileOptions::default();
        writer.start_file("safe/data.txt",options).unwrap();
        writer.write_all(b"ok").unwrap();
        writer.start_file("../escape.txt",options).unwrap();
        writer.write_all(b"no").unwrap();
        let data=writer.finish().unwrap().into_inner();
        let out=tempfile::tempdir().unwrap();
        let count=extract_archive_all(std::io::Cursor::new(data),out.path()).unwrap();
        assert_eq!(count,1);
        assert_eq!(fs::read(out.path().join("safe/data.txt")).unwrap(),b"ok");
        assert!(!out.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn extracts_safe_archive_entries_and_skips_traversal() {
        let mut writer=zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options=zip::write::SimpleFileOptions::default();
        writer.start_file("nested/value.txt",options).unwrap();
        writer.write_all(b"safe").unwrap();
        writer.start_file("../outside.txt",options).unwrap();
        writer.write_all(b"unsafe").unwrap();
        let data=writer.finish().unwrap().into_inner();
        let out=tempfile::tempdir().unwrap();
        let extracted=extract_archive_all(std::io::Cursor::new(data),out.path()).unwrap();
        assert_eq!(extracted,1);
        assert_eq!(fs::read(out.path().join("nested/value.txt")).unwrap(),b"safe");
    }

    #[test]
    fn creates_zip_with_only_allowlisted_resources() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("assets")).unwrap();
        fs::write(source.path().join("assets/icon.png"), b"png-data").unwrap();
        fs::write(source.path().join("classes.dex"), b"dex-data").unwrap();
        let output = tempfile::NamedTempFile::new().unwrap();
        let (count, bytes) = create_resource_zip(source.path(), output.path()).unwrap();
        assert_eq!(count, 1);
        assert_eq!(bytes, 8);
        let file = File::open(output.path()).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        assert_eq!(archive.len(), 1);
        let mut icon = archive.by_name("assets/icon.png").unwrap();
        let mut content = Vec::new();
        icon.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"png-data");
    }

    #[test]
    fn executable_extensions_are_not_resource_exports() {
        assert!(!is_allowed_resource("classes.dex"));
        assert!(!is_allowed_resource("payload.class"));
        assert!(!is_allowed_resource("nested/app.apk"));
        assert!(is_allowed_resource("assets/icon.png"));
    }

    #[test]
    fn parses_minimal_pe64_dll_headers() {
        let mut bytes = vec![0u8; 0x80 + 4 + 20 + 240 + 40];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&(0x8664u16).to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&(1u16).to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&(240u16).to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&(0x2000u16).to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&(0x20bu16).to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&(3u16).to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&(16u32).to_le_bytes());
        let report = parse_pe_headers(&bytes).unwrap();
        assert_eq!(report.machine_name, "x86_64");
        assert!(report.is_64_bit);
        assert!(report.is_dll);
        assert_eq!(report.section_count, 1);
        assert!(report.imports.is_empty());
        assert!(report.exports.is_empty());
    }

    #[test]
    fn rejects_non_pe_dll_bytes() {
        assert!(parse_pe_headers(b"not a PE file").is_err());
    }

    fn parses_java_class_header() {
        let bytes = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 69, 0, 12];
        let header = parse_class_header(&bytes).unwrap();
        assert_eq!(header.major_version, 69);
        assert_eq!(header.constant_pool_count, 12);
    }
    #[test]
    fn parses_minimal_dex_header() {
        let mut bytes = vec![0u8; 0x70];
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        bytes[32..36].copy_from_slice(&(0x70u32).to_le_bytes());
        bytes[36..40].copy_from_slice(&(0x70u32).to_le_bytes());
        bytes[40..44].copy_from_slice(&(0x12345678u32).to_le_bytes());
        let header = parse_dex_header(&bytes).unwrap();
        assert_eq!(header.version, "035");
        assert_eq!(header.file_size, 0x70);
        assert_eq!(header.class_defs_size, 0);
    }

    #[test]
    fn rejects_truncated_dex_header() {
        assert!(parse_dex_header(b"dex\n035\0").is_err());
    }

}


#[derive(Debug, Clone, Serialize)]
pub struct ProtectionIndicator {
    pub category: String,
    pub matching_classes: usize,
    pub matched_strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectionScanReport {
    pub classes_scanned: usize,
    pub classes_with_parse_errors: usize,
    pub indicators: Vec<ProtectionIndicator>,
    pub limitations: Vec<String>,
}

const INDICATOR_RULES: &[(&str, &[&str])] = &[
    ("reflection_dynamic_calls", &["java/lang/reflect", "java/lang/invoke/methodhandles", "class.forname", "getdeclaredmethod"]),
    ("dynamic_code_loading", &["dalvik/system/dexclassloader", "java/net/urlclassloader", "defineclass", "loadclass"]),
    ("debugger_runtime_checks", &["android/os/debug", "isdebuggerconnected", "java/lang/management/managementfactory"]),
    ("integrity_digest", &["java/security/messagedigest", "checksums", "signature"]),
    ("crypto_transforms", &["javax/crypto/cipher", "javax/crypto/mac", "secretkeyfactory"]),
    ("native_linkage", &["native", "system.loadlibrary", "runtime.load"]),
    ("network_apis", &["java/net/socket", "java/net/http", "okhttp", "java/net/URLConnection"]),
];

/// Scans JVM CLASS constant-pool strings from a ZIP/JAR. Results are heuristic
/// indicators only: they do not prove a feature is active or absent.
pub fn scan_archive_protection<R: Read + Seek>(reader: R) -> Result<ProtectionScanReport, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }

    let mut report = ProtectionScanReport {
        classes_scanned: 0,
        classes_with_parse_errors: 0,
        indicators: INDICATOR_RULES.iter().map(|(category, _)| ProtectionIndicator {
            category: (*category).to_owned(),
            matching_classes: 0,
            matched_strings: Vec::new(),
        }).collect(),
        limitations: vec![
            "Constant-pool text matching is heuristic, not proof of runtime behavior.".to_owned(),
            "DEX bytecode, native machine code, runtime state, and remote components are not analyzed.".to_owned(),
            "No matching string does not prove that a capability or protection is absent.".to_owned(),
        ],
    };

    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") {
            continue;
        }
        let class_name = entry.name().to_owned();
        let declared = entry.size();
        if declared > 32 * 1024 * 1024 {
            report.classes_with_parse_errors += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(declared.min(4 * 1024 * 1024) as usize);
        entry.take(32 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS scan exceeds 512 MiB read limit".to_owned());
        }
        let parsed = match inspect_class_strings(&bytes, &class_name) {
            Ok(value) => value,
            Err(_) => {
                report.classes_with_parse_errors += 1;
                continue;
            }
        };
        report.classes_scanned += 1;
        let joined = parsed.utf8_constants.join("\\n").to_ascii_lowercase();
        for (indicator, (_, needles)) in report.indicators.iter_mut().zip(INDICATOR_RULES.iter()) {
            let mut found = false;
            for needle in *needles {
                if joined.contains(&needle.to_ascii_lowercase()) {
                    found = true;
                    if indicator.matched_strings.len() < 12 && !indicator.matched_strings.iter().any(|s| s == needle) {
                        indicator.matched_strings.push((*needle).to_owned());
                    }
                }
            }
            if found { indicator.matching_classes += 1; }
        }
    }
    Ok(report)
}

pub fn write_protection_report(report: &ProtectionScanReport, mut output: impl Write) -> Result<(), String> {
    writeln!(output, "BEBEBE X · Rust protection indicators").map_err(|e| e.to_string())?;
    writeln!(output, "CLASS files parsed: {}", report.classes_scanned).map_err(|e| e.to_string())?;
    writeln!(output, "CLASS parse errors: {}", report.classes_with_parse_errors).map_err(|e| e.to_string())?;
    for indicator in &report.indicators {
        writeln!(output, "\n[{}] matching classes: {}", indicator.category, indicator.matching_classes)
            .map_err(|e| e.to_string())?;
        if indicator.matched_strings.is_empty() {
            writeln!(output, "  no constant-pool text indicators found").map_err(|e| e.to_string())?;
        } else {
            for value in &indicator.matched_strings {
                writeln!(output, "  - {}", value).map_err(|e| e.to_string())?;
            }
        }
    }
    writeln!(output, "\nLimitations:").map_err(|e| e.to_string())?;
    for note in &report.limitations {
        writeln!(output, "- {}", note).map_err(|e| e.to_string())?;
    }
    Ok(())
}


#[derive(Debug, Clone, Serialize)]
pub struct DexHeader {
    pub version: String,
    pub checksum: u32,
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub string_ids_size: u32,
    pub type_ids_size: u32,
    pub proto_ids_size: u32,
    pub field_ids_size: u32,
    pub method_ids_size: u32,
    pub class_defs_size: u32,
    pub data_size: u32,
}

/// Parses and validates the fixed 0x70-byte DEX header. This does not parse
/// instructions or infer runtime behavior.
pub fn parse_dex_header(bytes: &[u8]) -> Result<DexHeader, String> {
    if bytes.len() < 0x70 { return Err("DEX header is truncated".to_owned()); }
    if &bytes[0..4] != b"dex\n" || bytes[7] != 0 {
        return Err("Invalid DEX magic".to_owned());
    }
    if !bytes[4..7].iter().all(|b| b.is_ascii_digit()) {
        return Err("Invalid DEX version".to_owned());
    }
    let read_u32 = |offset: usize| -> u32 {
        u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
    };
    let file_size = read_u32(32);
    let header_size = read_u32(36);
    let endian_tag = read_u32(40);
    if header_size != 0x70 { return Err(format!("Unsupported DEX header size: {header_size}")); }
    if endian_tag != 0x12345678 && endian_tag != 0x78563412 {
        return Err(format!("Invalid DEX endian tag: 0x{endian_tag:08x}"));
    }
    if file_size < header_size || file_size as usize > bytes.len() {
        return Err("DEX declared file size is outside available data".to_owned());
    }
    let checked_section = |size_offset: usize, data_offset: usize, label: &str| -> Result<u32, String> {
        let count = read_u32(size_offset);
        let offset = read_u32(data_offset);
        if count == 0 {
            if offset != 0 { return Err(format!("DEX {label} offset is nonzero for empty section")); }
        } else if offset < header_size || offset >= file_size {
            return Err(format!("DEX {label} section offset is out of bounds"));
        }
        Ok(count)
    };
    Ok(DexHeader {
        version: String::from_utf8_lossy(&bytes[4..7]).into_owned(),
        checksum: read_u32(8),
        file_size,
        header_size,
        endian_tag,
        string_ids_size: checked_section(56, 60, "string_ids")?,
        type_ids_size: checked_section(64, 68, "type_ids")?,
        proto_ids_size: checked_section(72, 76, "proto_ids")?,
        field_ids_size: checked_section(80, 84, "field_ids")?,
        method_ids_size: checked_section(88, 92, "method_ids")?,
        class_defs_size: checked_section(96, 100, "class_defs")?,
        data_size: read_u32(104),
    })
}


#[derive(Debug, Clone, Serialize)]
pub struct DexEntryReport {
    pub entry_name: String,
    pub header: Option<DexHeader>,
    pub error: Option<String>,
}

/// Inspects DEX headers embedded in a ZIP/JAR without executing or modifying them.
pub fn inspect_archive_dex_headers<R: Read + Seek>(reader: R) -> Result<Vec<DexEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut reports = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".dex") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 128 * 1024 * 1024 {
            reports.push(DexEntryReport { entry_name, header: None, error: Some("DEX entry exceeds 128 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        entry.take(128 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("DEX read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("DEX header scan exceeds 512 MiB read limit".to_owned());
        }
        match parse_dex_header(&bytes) {
            Ok(header) => reports.push(DexEntryReport { entry_name, header: Some(header), error: None }),
            Err(error) => reports.push(DexEntryReport { entry_name, header: None, error: Some(error) }),
        }
    }
    Ok(reports)
}


#[derive(Debug, Clone, Serialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeReport {
    pub machine: u16,
    pub machine_name: String,
    pub is_64_bit: bool,
    pub section_count: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub is_dll: bool,
    pub subsystem: Option<u16>,
    pub clr_runtime_present: bool,
    pub dotnet_metadata_version: Option<String>,
    pub dotnet_metadata_streams: Vec<String>,
    pub dotnet_module_name: Option<String>,
    pub dotnet_types: Vec<DotNetTypeInfo>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<String>,
    pub sections: Vec<PeSection>,
    pub warnings: Vec<String>,
}


#[derive(Debug, Clone, Serialize)]
pub struct DotNetTypeInfo {
    pub namespace: String,
    pub name: String,
    pub methods: Vec<String>,
    pub method_rvas: Vec<u32>,
    pub method_il_sizes: Vec<Option<u32>>,
    pub method_il_prefixes: Vec<Option<String>>,
    pub method_il_instructions: Vec<Option<Vec<String>>>,
}

fn read_heap_index(bytes: &[u8], offset: usize, width: usize) -> Option<usize> {
    match width {
        2 => read_u16_le(bytes, offset).ok().map(|v| v as usize),
        4 => read_u32_le(bytes, offset).ok().map(|v| v as usize),
        _ => None,
    }
}

fn heap_string(heap: &[u8], index: usize, limit: usize) -> Option<String> {
    if index == 0 { return Some(String::new()); }
    let tail = heap.get(index..)?;
    let len = tail.iter().take(limit).position(|b| *b == 0)?;
    let value = String::from_utf8_lossy(&tail[..len]).into_owned();
    if value.chars().any(|c| c.is_control()) { None } else { Some(value) }
}

/// Reads TypeDef and MethodDef names from bounded ECMA-335 metadata tables.
fn parse_dotnet_type_rows(tables: &[u8], strings: &[u8], image: &[u8], sections: &[PeSection]) -> Vec<DotNetTypeInfo> {
    if tables.len() < 24 { return Vec::new(); }
    let heap_sizes = tables[6];
    let str_w = if heap_sizes & 1 != 0 { 4 } else { 2 };
    let guid_w = if heap_sizes & 2 != 0 { 4 } else { 2 };
    let blob_w = if heap_sizes & 4 != 0 { 4 } else { 2 };
    let valid = u64::from_le_bytes(tables[8..16].try_into().unwrap());
    let mut counts = [0u32; 64];
    let mut cursor = 24usize;
    for id in 0..64 {
        if valid & (1u64 << id) != 0 {
            let Some(count) = read_u32_le(tables, cursor).ok() else { return Vec::new(); };
            if count > 1_000_000 { return Vec::new(); }
            counts[id] = count;
            cursor = match cursor.checked_add(4) { Some(v) => v, None => return Vec::new() };
        }
    }
    let index_w = |table: usize| if counts[table] < 65_536 { 2usize } else { 4usize };
    let coded_w = |max_rows: u32, tag_bits: u32| if max_rows < (1u32 << (16 - tag_bits)) { 2usize } else { 4usize };
    let resolution_scope_w = coded_w(*[counts[0], counts[26], counts[35], counts[1]].iter().max().unwrap(), 2);
    let typedef_or_ref_w = coded_w(*[counts[2], counts[1], counts[27]].iter().max().unwrap(), 2);
    let member_ref_parent_w = coded_w(*[counts[2], counts[1], counts[26], counts[6], counts[27]].iter().max().unwrap(), 3);
    let row_sizes = [
        2 + str_w + 3 * guid_w,
        resolution_scope_w + 2 * str_w,
        4 + 2 * str_w + typedef_or_ref_w + index_w(4) + index_w(6),
        index_w(4),
        2 + str_w + blob_w,
        index_w(6),
        8 + str_w + blob_w + index_w(8),
        index_w(4),
        4 + str_w + blob_w,
        index_w(2) + typedef_or_ref_w,
        member_ref_parent_w + str_w + blob_w,
    ];
    let mut offsets = [0usize; 11];
    let mut table_cursor = cursor;
    for id in 0..11 {
        offsets[id] = table_cursor;
        let size = match row_sizes[id].checked_mul(counts[id] as usize)
            .and_then(|v| table_cursor.checked_add(v)) { Some(v) => v, None => return Vec::new() };
        table_cursor = size;
    }
    // Unoptimized #- metadata may contain FieldPtr/MethodPtr indirection tables.
    // Keep this first implementation conservative rather than mislabeling rows.
    if counts[2] == 0 || counts[6] == 0 || counts[3] != 0 || counts[5] != 0 { return Vec::new(); }
    if table_cursor > tables.len() { return Vec::new(); }
    let mut member_ref_names = vec![None; (counts[10] as usize).min(65_536) + 1];
    for rid in 1..member_ref_names.len() {
        let row = offsets[10] + (rid - 1) * row_sizes[10];
        let Some(name_idx) = read_heap_index(tables, row + member_ref_parent_w, str_w) else { break; };
        member_ref_names[rid] = heap_string(strings, name_idx, 512).filter(|name| !name.is_empty());
    }
    let type_row = row_sizes[2];
    let method_row = row_sizes[6];
    let method_name_offset = 8;
    // Build a bounded MethodDef RID -> name table for resolving 0x06xxxxxx IL tokens.
    let mut method_token_names = vec![None; (counts[6] as usize).min(65_536) + 1];
    for rid in 1..method_token_names.len() {
        let row = offsets[6] + (rid - 1) * method_row;
        let Some(name_idx) = read_heap_index(tables, row + method_name_offset, str_w) else { break; };
        method_token_names[rid] = heap_string(strings, name_idx, 512).filter(|name| !name.is_empty());
    }
    let mut parsed = Vec::new();
    let mut total_methods = 0usize;
    for i in 0..(counts[2] as usize).min(256) {
        let row = offsets[2] + i * type_row;
        let Some(name_idx) = read_heap_index(tables, row + 4, str_w) else { break; };
        let Some(ns_idx) = read_heap_index(tables, row + 4 + str_w, str_w) else { break; };
        let Some(method_start) = read_heap_index(tables, row + 4 + 2 * str_w + typedef_or_ref_w + index_w(4), index_w(6)) else { break; };
        let method_end = if i + 1 < counts[2] as usize {
            let next = offsets[2] + (i + 1) * type_row;
            read_heap_index(tables, next + 4 + 2 * str_w + typedef_or_ref_w + index_w(4), index_w(6)).unwrap_or(counts[6] as usize + 1)
        } else { counts[6] as usize + 1 };
        let Some(name) = heap_string(strings, name_idx, 512) else { continue; };
        let Some(namespace) = heap_string(strings, ns_idx, 512) else { continue; };
        if name.is_empty() { continue; }
        let mut methods = Vec::new();
        let mut method_rvas = Vec::new();
        let mut method_il_sizes = Vec::new();
        let mut method_il_prefixes = Vec::new();
        let mut method_il_instructions = Vec::new();
        let first = method_start.max(1);
        let last = method_end.min(counts[6] as usize + 1);
        if first <= last {
            for method_index in first..last {
                if methods.len() >= 64 || total_methods >= 2048 { break; }
                let mrow = offsets[6] + (method_index - 1) * method_row;
                let Some(method_rva) = read_u32_le(tables, mrow).ok() else { break; };
                let Some(method_name_idx) = read_heap_index(tables, mrow + method_name_offset, str_w) else { break; };
                if let Some(method_name) = heap_string(strings, method_name_idx, 512) {
                    if !method_name.is_empty() {
                        methods.push(method_name);
                        method_rvas.push(method_rva);
                        method_il_sizes.push(read_dotnet_method_body_size(image, sections, method_rva));
                        method_il_prefixes.push(read_dotnet_method_il_prefix(image, sections, method_rva));
                        method_il_instructions.push(read_dotnet_method_il_prefix(image, sections, method_rva).and_then(|_| decode_dotnet_il_prefix(image, sections, method_rva, &method_token_names, &member_ref_names)));
                        total_methods += 1;
                    }
                }
            }
        }
        parsed.push(DotNetTypeInfo { namespace, name, methods, method_rvas, method_il_sizes, method_il_prefixes, method_il_instructions });
    }
    parsed
}

#[derive(Debug, Clone, Serialize)]
pub struct PeImport {
    pub library: String,
    pub functions: Vec<String>,
}

fn pe_rva_to_offset(rva: u32, sections: &[PeSection], bytes_len: usize) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address && rva - section.virtual_address < span {
            let delta = (rva - section.virtual_address) as usize;
            if delta >= section.raw_size as usize { return None; }
            let offset = (section.raw_pointer as usize).checked_add(delta)?;
            return (offset < bytes_len).then_some(offset);
        }
    }
    ((rva as usize) < bytes_len).then_some(rva as usize)
}

fn read_c_string(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let end = tail.iter().take(max_len).position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let end = offset.checked_add(2).ok_or("PE offset overflow")?;
    let slice = bytes.get(offset..end).ok_or("PE structure truncated")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("PE offset overflow")?;
    let slice = bytes.get(offset..end).ok_or("PE structure truncated")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}



/// Returns the declared IL code size from a tiny or fat CLR method header.
/// This reads bytes only; it never executes the method.
/// Returns a small hexadecimal prefix of a method's IL byte stream for inspection only.
/// This is deliberately not presented as decoded instructions or source code.
fn read_dotnet_method_il_prefix(image: &[u8], sections: &[PeSection], method_rva: u32) -> Option<String> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    let (header_bytes, code_size) = match first & 0x3 {
        0x2 => (1usize, (first >> 2) as usize),
        0x3 => {
            let flags_size = read_u16_le(image, offset).ok()?;
            let dwords = (flags_size >> 12) as usize;
            if dwords < 3 || dwords > 15 { return None; }
            let header = dwords.checked_mul(4)?;
            let size = read_u32_le(image, offset.checked_add(4)?).ok()? as usize;
            if size > 1024 * 1024 { return None; }
            (header, size)
        }
        _ => return None,
    };
    let start = offset.checked_add(header_bytes)?;
    let end = start.checked_add(code_size)?.min(image.len());
    if start > end { return None; }
    let bytes = &image[start..end.min(start.saturating_add(24))];
    if bytes.is_empty() { return None; }
    Some(bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "))
}

fn read_dotnet_method_body_size(image: &[u8], sections: &[PeSection], method_rva: u32) -> Option<u32> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    match first & 0x3 {
        0x2 => Some((first >> 2) as u32),
        0x3 => {
            let flags_size = read_u16_le(image, offset).ok()?;
            let header_dwords = (flags_size >> 12) as usize;
            if header_dwords < 3 || header_dwords > 15 { return None; }
            let header_bytes = header_dwords.checked_mul(4)?;
            offset.checked_add(header_bytes)?.checked_sub(1)?;
            let code_size = read_u32_le(image, offset + 4).ok()?;
            if code_size > 1024 * 1024 { return None; }
            let code_start = offset.checked_add(header_bytes)?;
            let code_end = code_start.checked_add(code_size as usize)?;
            if code_end > image.len() { return None; }
            Some(code_size)
        }
        _ => None,
    }
}

/// Decodes a bounded prefix of common ECMA-335 IL instructions. Unknown opcodes are
/// represented as bytes and decoding stops rather than guessing their operand width.
fn decode_dotnet_il_prefix(image: &[u8], sections: &[PeSection], method_rva: u32, method_token_names: &[Option<String>], member_ref_names: &[Option<String>]) -> Option<Vec<String>> {
    if method_rva == 0 { return None; }
    let offset = pe_rva_to_offset(method_rva, sections, image.len())?;
    let first = *image.get(offset)?;
    let (header, size) = match first & 3 {
        2 => (1usize, (first >> 2) as usize),
        3 => {
            let flags = read_u16_le(image, offset).ok()?;
            let dwords = (flags >> 12) as usize;
            if dwords < 3 || dwords > 15 { return None; }
            (dwords.checked_mul(4)?, read_u32_le(image, offset.checked_add(4)?).ok()? as usize)
        }
        _ => return None,
    };
    if size > 1024 * 1024 { return None; }
    let start = offset.checked_add(header)?;
    let end = start.checked_add(size)?;
    let code = image.get(start..end)?;
    let mut pc = 0usize;
    let mut out = Vec::new();
    while pc < code.len() && out.len() < 32 {
        let at = pc;
        let op = code[pc]; pc += 1;
        let (name, operand) = if op == 0xFE {
            let second = *code.get(pc)?; pc += 1;
            let name = match second {
                0x00=>"arglist",0x01=>"ceq",0x02=>"cgt",0x03=>"cgt.un",0x04=>"clt",0x05=>"clt.un",
                0x06=>"ldftn",0x07=>"ldvirtftn",0x09=>"ldarg",0x0A=>"ldarga",0x0B=>"starg",
                0x0C=>"ldloc",0x0D=>"ldloca",0x0E=>"stloc",0x0F=>"localloc",0x11=>"endfilter",
                0x12=>"unaligned.",0x13=>"volatile.",0x14=>"tail.",0x15=>"initobj",0x16=>"constrained.",
                0x17=>"cpblk",0x18=>"initblk",0x19=>"no.",0x1A=>"rethrow",0x1C=>"sizeof",
                0x1D=>"refanytype",0x1E=>"readonly.",_=>break
            };
            let operand = match second {
                0x06|0x07|0x15|0x16|0x1C=>4usize,
                0x09..=0x0E=>2usize,
                0x12|0x19=>1usize,
                _=>0usize
            };
            (name, operand)
        } else {
            let name = match op {
                0x00=>"nop",0x01=>"break",0x02=>"ldarg.0",0x03=>"ldarg.1",0x04=>"ldarg.2",0x05=>"ldarg.3",
                0x06=>"ldloc.0",0x07=>"ldloc.1",0x08=>"ldloc.2",0x09=>"ldloc.3",0x0A=>"stloc.0",0x0B=>"stloc.1",0x0C=>"stloc.2",0x0D=>"stloc.3",
                0x0E=>"ldarg.s",0x0F=>"ldarga.s",0x10=>"starg.s",0x11=>"ldloc.s",0x12=>"ldloca.s",0x13=>"stloc.s",0x14=>"ldnull",0x15=>"ldc.i4.m1",
                0x16=>"ldc.i4.0",0x17=>"ldc.i4.1",0x18=>"ldc.i4.2",0x19=>"ldc.i4.3",0x1A=>"ldc.i4.4",0x1B=>"ldc.i4.5",0x1C=>"ldc.i4.6",0x1D=>"ldc.i4.7",0x1E=>"ldc.i4.8",
                0x1F=>"ldc.i4.s",0x20=>"ldc.i4",0x21=>"ldc.i8",0x22=>"ldc.r4",0x23=>"ldc.r8",0x25=>"dup",0x26=>"pop",0x27=>"jmp",0x28=>"call",0x29=>"calli",0x2A=>"ret",
                0x2B=>"br.s",0x2C=>"brfalse.s",0x2D=>"brtrue.s",0x2E=>"beq.s",0x2F=>"bge.s",0x30=>"bgt.s",0x31=>"ble.s",0x32=>"blt.s",0x33=>"bne.un.s",0x34=>"bge.un.s",0x35=>"bgt.un.s",0x36=>"ble.un.s",0x37=>"blt.un.s",
                0x38=>"br",0x39=>"brfalse",0x3A=>"brtrue",0x3B=>"beq",0x3C=>"bge",0x3D=>"bgt",0x3E=>"ble",0x3F=>"blt",0x40=>"bne.un",0x41=>"bge.un",0x42=>"bgt.un",0x43=>"ble.un",0x44=>"blt.un",0x45=>"switch",
                0x46=>"ldind.i1",0x47=>"ldind.u1",0x48=>"ldind.i2",0x49=>"ldind.u2",0x4A=>"ldind.i4",0x4B=>"ldind.u4",0x4C=>"ldind.i8",0x4D=>"ldind.i",0x4E=>"ldind.r4",0x4F=>"ldind.r8",0x50=>"ldind.ref",
                0x51=>"stind.ref",0x52=>"stind.i1",0x53=>"stind.i2",0x54=>"stind.i4",0x55=>"stind.i8",0x56=>"stind.r4",0x57=>"stind.r8",
                0x58=>"add",0x59=>"sub",0x5A=>"mul",0x5B=>"div",0x5C=>"div.un",0x5D=>"rem",0x5E=>"rem.un",0x5F=>"and",0x60=>"or",0x61=>"xor",0x62=>"shl",0x63=>"shr",0x64=>"shr.un",0x65=>"neg",0x66=>"not",
                0x67=>"conv.i1",0x68=>"conv.i2",0x69=>"conv.i4",0x6A=>"conv.i8",0x6B=>"conv.r4",0x6C=>"conv.r8",0x6D=>"conv.u4",0x6E=>"conv.u8",
                0x6F=>"callvirt",0x70=>"cpobj",0x71=>"ldobj",0x72=>"ldstr",0x73=>"newobj",0x74=>"castclass",0x75=>"isinst",0x76=>"conv.r.un",0x79=>"unbox",0x7A=>"throw",
                0x7B=>"ldfld",0x7C=>"ldflda",0x7D=>"stfld",0x7E=>"ldsfld",0x7F=>"ldsflda",0x80=>"stsfld",0x81=>"stobj",0x8C=>"box",0x8D=>"newarr",0x8E=>"ldlen",0x8F=>"ldelema",
                0x90=>"ldelem.i1",0x91=>"ldelem.u1",0x92=>"ldelem.i2",0x93=>"ldelem.u2",0x94=>"ldelem.i4",0x95=>"ldelem.u4",0x96=>"ldelem.i8",0x97=>"ldelem.i",0x98=>"ldelem.r4",0x99=>"ldelem.r8",0x9A=>"ldelem.ref",
                0x9B=>"stelem.i",0x9C=>"stelem.i1",0x9D=>"stelem.i2",0x9E=>"stelem.i4",0x9F=>"stelem.i8",0xA0=>"stelem.r4",0xA1=>"stelem.r8",0xA2=>"stelem.ref",0xA3=>"ldelem",0xA4=>"stelem",0xA5=>"unbox.any",
                0xB3=>"conv.ovf.i1",0xB4=>"conv.ovf.u1",0xB5=>"conv.ovf.i2",0xB6=>"conv.ovf.u2",0xB7=>"conv.ovf.i4",0xB8=>"conv.ovf.u4",0xB9=>"conv.ovf.i8",0xBA=>"conv.ovf.u8",
                0xC2=>"refanyval",0xC3=>"ckfinite",0xC6=>"mkrefany",0xD0=>"ldtoken",0xD1=>"conv.u2",0xD2=>"conv.u1",0xD3=>"conv.i",0xD4=>"conv.ovf.i",0xD5=>"conv.ovf.u",
                0xD6=>"add.ovf",0xD7=>"add.ovf.un",0xD8=>"mul.ovf",0xD9=>"mul.ovf.un",0xDA=>"sub.ovf",0xDB=>"sub.ovf.un",0xDC=>"endfinally",0xDD=>"leave",0xDE=>"leave.s",0xDF=>"stind.i",0xE0=>"conv.u",_=>break
            };
            let n = match op {
                0x0E..=0x13|0x1F|0x2B..=0x37|0xDE=>1,
                0x20|0x27..=0x29|0x38..=0x44|0x6F..=0x75|0x79|0x7B..=0x81|0x8C..=0x8D|0x8F|0xA3..=0xA5|0xC2|0xC6|0xD0|0xDD=>4,
                0x21|0x23=>8,0x22=>4,
                0x45=>{let count=read_u32_le(code,pc).ok()? as usize; 4usize.checked_add(count.checked_mul(4)?)?},
                _=>0
            };
            (name,n)
        };
        let operand_end=pc.checked_add(operand)?;
        let bytes=code.get(pc..operand_end)?;
        let rendered=if operand==0 {String::new()} else if operand==4 && matches!(op,0x28|0x6F|0x72|0x73) {
            let token=u32::from_le_bytes(bytes.try_into().ok()?);
            let table=(token >> 24) as u8; let rid=(token & 0x00FF_FFFF) as usize;
            if table==0x06 { method_token_names.get(rid).and_then(|v|v.as_deref()).map(|name|format!("0x{token:08X} ({name})")).unwrap_or_else(||format!("0x{token:08X}")) }
            else if table==0x0A { member_ref_names.get(rid).and_then(|v|v.as_deref()).map(|name|format!("0x{token:08X} ({name})")).unwrap_or_else(||format!("0x{token:08X}")) }
            else { format!("0x{token:08X}") }
        } else {bytes.iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join("")};
        out.push(if rendered.is_empty(){format!("IL_{at:04X}: {name}")}else{format!("IL_{at:04X}: {name} {rendered}")});
        pc=operand_end;
    }
    Some(out)
}

/// Reads the CLR metadata root and stream directory without interpreting or executing IL.
fn inspect_dotnet_metadata(bytes: &[u8], sections: &[PeSection], clr_rva: Option<u32>) -> (Option<String>, Vec<String>, Option<String>, Vec<DotNetTypeInfo>) {
    let empty = (None, Vec::new(), None, Vec::new());
    let Some(clr_rva) = clr_rva else { return empty; };
    let Some(clr_offset) = pe_rva_to_offset(clr_rva, sections, bytes.len()) else { return empty; };
    let Some(metadata_rva) = read_u32_le(bytes, clr_offset + 8).ok() else { return empty; };
    let Some(metadata_size) = read_u32_le(bytes, clr_offset + 12).ok() else { return empty; };
    if metadata_rva == 0 || metadata_size < 20 { return empty; }
    let Some(root) = pe_rva_to_offset(metadata_rva, sections, bytes.len()) else { return empty; };
    let Some(end) = root.checked_add((metadata_size as usize).min(16 * 1024 * 1024)) else { return empty; };
    if end > bytes.len() || bytes.get(root..root.saturating_add(4)) != Some(b"BSJB") { return empty; }
    let Some(version_len) = read_u32_le(bytes, root + 12).ok().map(|v| v as usize) else { return empty; };
    if version_len == 0 || version_len > 1024 { return empty; }
    let Some(version_start) = root.checked_add(16) else { return empty; };
    let Some(version_end) = version_start.checked_add(version_len) else { return empty; };
    if version_end > end { return empty; }
    let version = String::from_utf8_lossy(&bytes[version_start..version_end]).trim_matches(char::from(0)).trim().to_owned();
    let aligned = match version_end.checked_add(3) { Some(v) => v & !3, None => return empty };
    let stream_count = match read_u16_le(bytes, aligned + 2) { Ok(v) => v.min(32), Err(_) => return empty };
    let mut cursor = match aligned.checked_add(4) { Some(v) => v, None => return empty };
    let mut streams = Vec::new();
    let mut stream_ranges = BTreeMap::<String, (usize, usize)>::new();
    for _ in 0..stream_count {
        if cursor.checked_add(8).map_or(true, |v| v > end) { break; }
        let offset = match read_u32_le(bytes, cursor) { Ok(v) => v as usize, Err(_) => break };
        let size = match read_u32_le(bytes, cursor + 4) { Ok(v) => v as usize, Err(_) => break };
        cursor += 8;
        let name_tail = match bytes.get(cursor..end) { Some(v) => v, None => break };
        let name_len = match name_tail.iter().take(32).position(|b| *b == 0) { Some(v) => v, None => break };
        let name = String::from_utf8_lossy(&name_tail[..name_len]).to_string();
        let padded = (name_len + 1 + 3) & !3;
        cursor = match cursor.checked_add(padded) { Some(v) => v, None => break };
        if offset <= metadata_size as usize && size <= (metadata_size as usize).saturating_sub(offset)
            && !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic()) {
            streams.push(name.clone());
            stream_ranges.insert(name, (root.saturating_add(offset), size));
        }
    }
    let mut module_name = None;
    let mut dotnet_types = Vec::new();
    let tables = stream_ranges.get("#~").or_else(|| stream_ranges.get("#-")).copied();
    if let (Some((tables_start, tables_size)), Some((strings_start, strings_size))) = (tables, stream_ranges.get("#Strings").copied()) {
        if tables_size >= 24 && tables_start.checked_add(tables_size).map_or(false, |v| v <= end)
            && strings_start.checked_add(strings_size).map_or(false, |v| v <= end) {
            dotnet_types = parse_dotnet_type_rows(&bytes[tables_start..tables_start + tables_size], &bytes[strings_start..strings_start + strings_size], bytes, sections);
            let heap_sizes = bytes[tables_start + 6];
            let valid = u64::from_le_bytes(bytes[tables_start + 8..tables_start + 16].try_into().unwrap());
            let mut rows_cursor = tables_start + 24;
            let mut module_rows = 0u32;
            let mut rows_ok = true;
            for table_id in 0..64 {
                if valid & (1u64 << table_id) != 0 {
                    let count = match read_u32_le(bytes, rows_cursor) { Ok(v) => v, Err(_) => { rows_ok = false; break; } };
                    if table_id == 0 { module_rows = count; }
                    rows_cursor += 4;
                }
            }
            if rows_ok && module_rows > 0 && rows_cursor.checked_add(2).map_or(false, |v| v <= tables_start + tables_size) {
                let string_width = if heap_sizes & 1 != 0 { 4 } else { 2 };
                let name_index = if string_width == 4 {
                    read_u32_le(bytes, rows_cursor + 2).ok().map(|v| v as usize)
                } else {
                    read_u16_le(bytes, rows_cursor + 2).ok().map(|v| v as usize)
                };
                if let Some(index) = name_index.filter(|v| *v > 0 && *v < strings_size) {
                    if let Some(name) = read_c_string(bytes, strings_start + index, 260) {
                        if !name.is_empty() && name.chars().all(|c| !c.is_control()) { module_name = Some(name); }
                    }
                }
            }
        }
    }
    (if version.is_empty() { None } else { Some(version) }, streams, module_name, dotnet_types)
}

/// Parses PE/COFF headers and section metadata. It does not execute or modify the DLL.
pub fn parse_pe_headers(bytes: &[u8]) -> Result<PeReport, String> {
    if bytes.get(0..2) != Some(b"MZ") { return Err("Missing MZ signature".to_owned()); }
    let pe_offset = read_u32_le(bytes, 0x3c)? as usize;
    let signature_end = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    if bytes.get(pe_offset..signature_end) != Some(b"PE\0\0") {
        return Err("Missing PE signature".to_owned());
    }
    let coff = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    let machine = read_u16_le(bytes, coff)?;
    let section_count = read_u16_le(bytes, coff + 2)?;
    let timestamp = read_u32_le(bytes, coff + 4)?;
    let optional_size = read_u16_le(bytes, coff + 16)? as usize;
    let characteristics = read_u16_le(bytes, coff + 18)?;
    if section_count > 96 { return Err(format!("Unreasonable PE section count: {section_count}")); }
    let optional = coff.checked_add(20).ok_or("PE offset overflow")?;
    let optional_end = optional.checked_add(optional_size).ok_or("PE offset overflow")?;
    let magic = read_u16_le(bytes, optional)?;
    let is_64_bit = match magic { 0x10b => false, 0x20b => true, _ => return Err(format!("Unsupported PE optional header magic: 0x{magic:04x}")) };
    if optional_end > bytes.len() { return Err("PE optional header is truncated".to_owned()); }
    let subsystem = if optional_size >= 70 { Some(read_u16_le(bytes, optional + 68)?) } else { None };
    let number_dirs_offset = if is_64_bit { optional + 108 } else { optional + 92 };
    let directories_offset = if is_64_bit { optional + 112 } else { optional + 96 };
    let directory_count = if number_dirs_offset + 4 <= optional_end { read_u32_le(bytes, number_dirs_offset)? } else { 0 };
    let clr_runtime_present = if directory_count > 14 && directories_offset + 15 * 8 <= optional_end {
        let clr_rva = read_u32_le(bytes, directories_offset + 14 * 8)?;
        let clr_size = read_u32_le(bytes, directories_offset + 14 * 8 + 4)?;
        clr_rva != 0 && clr_size != 0
    } else { false };

    let section_table = optional_end;
    let mut sections = Vec::with_capacity(section_count as usize);
    let mut warnings = Vec::new();
    for index in 0..section_count as usize {
        let offset = section_table.checked_add(index.checked_mul(40).ok_or("Section offset overflow")?)
            .ok_or("Section offset overflow")?;
        let header = bytes.get(offset..offset + 40).ok_or("PE section table is truncated")?;
        let name_end = header[..8].iter().position(|b| *b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
        let virtual_size = read_u32_le(bytes, offset + 8)?;
        let virtual_address = read_u32_le(bytes, offset + 12)?;
        let raw_size = read_u32_le(bytes, offset + 16)?;
        let raw_pointer = read_u32_le(bytes, offset + 20)? as usize;
        let section_characteristics = read_u32_le(bytes, offset + 36)?;
        if raw_size > 0 && raw_pointer.checked_add(raw_size as usize).map_or(true, |end| end > bytes.len()) {
            warnings.push(format!("Section {name} raw data extends beyond available file bytes"));
        }
        sections.push(PeSection { name, virtual_size, virtual_address, raw_size, raw_pointer: raw_pointer as u32, characteristics: section_characteristics });
    }
    let machine_name = match machine {
        0x014c => "x86", 0x8664 => "x86_64", 0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64", 0x0200 => "IA64", _ => "Unknown",
    }.to_owned();

    let data_directory = |index: usize| -> Option<(u32, u32)> {
        if index >= directory_count as usize { return None; }
        let offset = directories_offset.checked_add(index.checked_mul(8)?)?;
        if offset.checked_add(8)? > optional_end { return None; }
        Some((read_u32_le(bytes, offset).ok()?, read_u32_le(bytes, offset + 4).ok()?))
    };
    let mut imports = Vec::new();
    if let Some((import_rva, import_size)) = data_directory(1) {
        if import_rva != 0 && import_size != 0 {
            if let Some(mut offset) = pe_rva_to_offset(import_rva, &sections, bytes.len()) {
                for _ in 0..4096 {
                    let descriptor = match bytes.get(offset..offset.saturating_add(20)) { Some(v) => v, None => break };
                    let original_thunk = u32::from_le_bytes(descriptor[0..4].try_into().unwrap());
                    let name_rva = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
                    let first_thunk = u32::from_le_bytes(descriptor[16..20].try_into().unwrap());
                    if original_thunk == 0 && name_rva == 0 && first_thunk == 0 { break; }
                    if let Some(name_offset) = pe_rva_to_offset(name_rva, &sections, bytes.len()) {
                        if let Some(library) = read_c_string(bytes, name_offset, 512) {
                            let thunk_rva = if original_thunk != 0 { original_thunk } else { first_thunk };
                            let mut functions = Vec::new();
                            if let Some(mut thunk_offset) = pe_rva_to_offset(thunk_rva, &sections, bytes.len()) {
                                let width = if is_64_bit { 8 } else { 4 };
                                for _ in 0..4096 {
                                    let value = if width == 8 {
                                        match bytes.get(thunk_offset..thunk_offset.saturating_add(8)) { Some(v) => u64::from_le_bytes(v.try_into().unwrap()), None => break }
                                    } else {
                                        match bytes.get(thunk_offset..thunk_offset.saturating_add(4)) { Some(v) => u32::from_le_bytes(v.try_into().unwrap()) as u64, None => break }
                                    };
                                    if value == 0 { break; }
                                    let ordinal_flag = if is_64_bit { 1u64 << 63 } else { 1u64 << 31 };
                                    if value & ordinal_flag != 0 {
                                        functions.push(format!("ordinal:{}", value & 0xffff));
                                    } else if let Some(hint_name) = pe_rva_to_offset(value as u32, &sections, bytes.len()) {
                                        if let Some(function) = read_c_string(bytes, hint_name.saturating_add(2), 512) {
                                            functions.push(function);
                                        }
                                    }
                                    thunk_offset = match thunk_offset.checked_add(width) { Some(v) => v, None => break };
                                }
                            }
                            imports.push(PeImport { library, functions });
                        }
                    }
                    offset = match offset.checked_add(20) { Some(v) => v, None => break };
                }
            } else { warnings.push("Import directory RVA cannot be mapped to file data".to_owned()); }
        }
    }

    let mut exports = Vec::new();
    if let Some((export_rva, export_size)) = data_directory(0) {
        if export_rva != 0 && export_size >= 40 {
            if let Some(offset) = pe_rva_to_offset(export_rva, &sections, bytes.len()) {
                if let Some(directory) = bytes.get(offset..offset.saturating_add(40)) {
                    let name_count = u32::from_le_bytes(directory[24..28].try_into().unwrap()).min(8192);
                    let names_rva = u32::from_le_bytes(directory[32..36].try_into().unwrap());
                    if let Some(mut names_offset) = pe_rva_to_offset(names_rva, &sections, bytes.len()) {
                        for _ in 0..name_count {
                            let name_rva = match bytes.get(names_offset..names_offset.saturating_add(4)) {
                                Some(v) => u32::from_le_bytes(v.try_into().unwrap()), None => break
                            };
                            if let Some(name_offset) = pe_rva_to_offset(name_rva, &sections, bytes.len()) {
                                if let Some(name) = read_c_string(bytes, name_offset, 512) { exports.push(name); }
                            }
                            names_offset = match names_offset.checked_add(4) { Some(v) => v, None => break };
                        }
                    }
                }
            } else { warnings.push("Export directory RVA cannot be mapped to file data".to_owned()); }
        }
    }

    let clr_directory_rva = data_directory(14).filter(|(rva, size)| *rva != 0 && *size >= 16).map(|(rva, _)| rva);
    let (dotnet_metadata_version, dotnet_metadata_streams, dotnet_module_name, dotnet_types) =
        inspect_dotnet_metadata(bytes, &sections, clr_directory_rva);

    Ok(PeReport {
        machine, machine_name, is_64_bit, section_count, timestamp, characteristics,
        is_dll: characteristics & 0x2000 != 0, subsystem, clr_runtime_present,
        dotnet_metadata_version, dotnet_metadata_streams, dotnet_module_name, dotnet_types,
        imports, exports, sections, warnings,
    })
}



#[derive(Debug, Clone, Serialize)]
pub struct ClassEntryReport {
    pub entry_name: String,
    pub structure: Option<ClassStructureReport>,
    pub error: Option<String>,
}

/// Parses CLASS metadata from a ZIP/JAR without extracting or executing entries.
pub fn inspect_archive_classes<R: Read + Seek>(reader: R) -> Result<Vec<ClassEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut results = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 8 * 1024 * 1024 {
            results.push(ClassEntryReport { entry_name, structure: None, error: Some("CLASS exceeds 8 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS inspection exceeds 512 MiB total read limit".to_owned());
        }
        match inspect_class_structure(&bytes) {
            Ok(structure) => results.push(ClassEntryReport { entry_name, structure: Some(structure), error: None }),
            Err(error) => results.push(ClassEntryReport { entry_name, structure: None, error: Some(error) }),
        }
    }
    Ok(results)
}

#[derive(Debug, Clone, Serialize)]
pub struct DllEntryReport {
    pub entry_name: String,
    pub pe: Option<PeReport>,
    pub error: Option<String>,
}

/// Finds DLLs embedded in ZIP/JAR files and inspects PE headers only.
pub fn inspect_archive_dlls<R: Read + Seek>(reader: R) -> Result<Vec<DllEntryReport>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut reports = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".dll") { continue; }
        let entry_name = entry.name().to_owned();
        if entry.size() > 256 * 1024 * 1024 {
            reports.push(DllEntryReport { entry_name, pe: None, error: Some("DLL exceeds 256 MiB inspection limit".to_owned()) });
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        entry.take(256 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("DLL read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("DLL inspection exceeds 512 MiB total read limit".to_owned());
        }
        match parse_pe_headers(&bytes) {
            Ok(pe) => reports.push(DllEntryReport { entry_name, pe: Some(pe), error: None }),
            Err(error) => reports.push(DllEntryReport { entry_name, pe: None, error: Some(error) }),
        }
    }
    Ok(reports)
}


#[derive(Debug, Clone, Serialize)]
pub struct JarManifest {
    pub main_attributes: std::collections::BTreeMap<String, String>,
}

/// Parses the main section of a JAR manifest, including continuation lines.
/// Attribute names are normalized to lowercase; values are kept as text.
pub fn parse_jar_manifest(text: &str) -> JarManifest {
    let mut attributes: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut previous_key: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() { break; }
        if line.starts_with(' ') {
            if let Some(key) = previous_key.as_ref() {
                if let Some(value) = attributes.get_mut(key) {
                    value.push_str(&line[1..]);
                }
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let normalized = key.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                let value = value.strip_prefix(' ').unwrap_or(value).to_owned();
                attributes.insert(normalized.clone(), value);
                previous_key = Some(normalized);
            } else {
                previous_key = None;
            }
        } else {
            previous_key = None;
        }
    }
    JarManifest { main_attributes: attributes }
}




#[derive(Debug, Clone, Serialize)]
pub struct ClassArchiveSummary {
    pub classes_total: usize,
    pub classes_parsed: usize,
    pub classes_with_errors: usize,
    pub methods_declared: usize,
    pub fields_declared: usize,
    pub symbolic_method_references: usize,
    pub class_major_versions: std::collections::BTreeMap<String, usize>,
    pub class_names_sample: Vec<String>,
    pub limitations: Vec<String>,
}

/// Streams CLASS entries and retains only aggregate statistics plus a small name sample.
/// This avoids holding every parsed class structure in memory on mobile devices.
pub fn inspect_archive_class_summary<R: Read + Seek>(reader: R) -> Result<ClassArchiveSummary, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP open failed: {e}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("Archive has {} entries; limit is {}", archive.len(), MAX_ENTRIES));
    }
    let mut summary = ClassArchiveSummary {
        classes_total: 0,
        classes_parsed: 0,
        classes_with_errors: 0,
        methods_declared: 0,
        fields_declared: 0,
        symbolic_method_references: 0,
        class_major_versions: std::collections::BTreeMap::new(),
        class_names_sample: Vec::new(),
        limitations: vec![
            "Статический анализ метаданных CLASS; байткод не исполняется.".to_owned(),
            "Символические ссылки не являются доказательством фактического вызова.".to_owned(),
            "DEX учитывается отдельно и здесь не разбирается.".to_owned(),
        ],
    };
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|e| format!("ZIP entry {index}: {e}"))?;
        if entry.is_dir() || !entry.name().to_ascii_lowercase().ends_with(".class") { continue; }
        summary.classes_total += 1;
        if entry.size() > 8 * 1024 * 1024 {
            summary.classes_with_errors += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)
            .map_err(|e| format!("CLASS read failed: {e}"))?;
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_TOTAL_UNCOMPRESSED {
            return Err("CLASS inspection exceeds 512 MiB total read limit".to_owned());
        }
        match inspect_class_structure(&bytes) {
            Ok(structure) => {
                summary.classes_parsed += 1;
                summary.methods_declared += structure.methods_count as usize;
                summary.fields_declared += structure.fields_count as usize;
                summary.symbolic_method_references += structure.method_references.len();
                *summary.class_major_versions.entry(structure.major_version.to_string()).or_insert(0) += 1;
                if summary.class_names_sample.len() < 200 {
                    summary.class_names_sample.push(structure.class_name);
                }
            }
            Err(_) => summary.classes_with_errors += 1,
        }
    }
    Ok(summary)
}


/// Reads a bounded UTF-8 text file through the Rust core.
pub fn read_text_file_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("File metadata: {e}"))?;
    if !metadata.is_file() {
        return Err("Selected path is not a regular file".to_owned());
    }
    if metadata.len() > max_bytes {
        return Err(format!("Text file exceeds the {} byte limit", max_bytes));
    }
    let bytes = fs::read(path).map_err(|e| format!("Text file read: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("Text file exceeds the {} byte limit", max_bytes));
    }
    String::from_utf8(bytes).map_err(|e| format!("Text file is not valid UTF-8: {e}"))
}

#[cfg(test)]
mod bounded_text_file_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reads_utf8_text_within_limit() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all("class Example {}".as_bytes()).unwrap();
        assert_eq!(
            read_text_file_bounded(file.path(), 64).unwrap(),
            "class Example {}"
        );
    }

    #[test]
    fn rejects_text_file_over_limit() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"12345").unwrap();
        assert!(read_text_file_bounded(file.path(), 4).unwrap_err().contains("limit"));
    }
}

// Android JNI smoke-test entry point. Keep the native ABI narrow and stable;
// archive analysis functions are exposed incrementally after the bridge is verified.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeVersion(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
) -> jni::sys::jstring {
    match env.new_string("BEBEBE X Rust Core 0.1.0") {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeInspectArchive(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&archive_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let file = File::open(path).map_err(|error| error.to_string())?;
            let report = inspect_archive(file)?;
            serde_json::to_string(&report).map_err(|error| error.to_string())
        });
    let output = result.unwrap_or_else(|error| {
        serde_json::json!({ "error": error }).to_string()
    });
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}



/// Reads a bounded UTF-8 source/report file without routing file IO through Kotlin.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeReadTextFile(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    file_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&file_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| read_text_file_bounded(Path::new(&path), 8 * 1024 * 1024));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_READ_ERROR] {error}"));
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


/// Formats the bounded PE/.NET report for the Android UI.
pub fn summarize_dll_report(raw_json: &str, file_name: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| format!("Invalid DLL report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) { return Err(error.to_owned()); }
    let string = |key: &str, fallback: &str| report.get(key).and_then(|v| v.as_str()).filter(|v| !v.is_empty()).map(str::to_owned).unwrap_or_else(|| fallback.to_owned());
    let count = |key: &str| report.get(key).and_then(|v| v.as_array()).map_or(0, |v| v.len());
    let clr = report.get("clr_runtime_present").and_then(|v| v.as_bool()).unwrap_or(false);
    let streams = report.get("dotnet_metadata_streams").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "))
        .filter(|s| !s.is_empty()).unwrap_or_else(|| "не найдены".to_owned());
    let types = report.get("dotnet_types").and_then(|v| v.as_array());
    let mut rendered_types = Vec::new();
    if let Some(items) = types {
        for item in items.iter().take(12) {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() { continue; }
            let ns = item.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            let full_name = if ns.is_empty() { name.to_owned() } else { format!("{ns}.{name}") };
            let mut rendered_methods = Vec::new();
            if let Some(methods) = item.get("methods").and_then(|v| v.as_array()) {
                for (i, method) in methods.iter().take(8).enumerate() {
                    let mut line = method.as_str().unwrap_or("").to_owned();
                    if let Some(size) = item.get("method_il_sizes").and_then(|v| v.get(i)).and_then(|v| v.as_u64()) {
                        line.push_str(&format!(" [IL: {size} байт]"));
                    }
                    if let Some(prefix) = item.get("method_il_prefixes").and_then(|v| v.get(i)).and_then(|v| v.as_str()).filter(|v| !v.is_empty()) {
                        line.push_str(&format!(" {{bytes: {prefix}}}"));
                    }
                    if let Some(decoded) = item.get("method_il_instructions").and_then(|v| v.get(i)).and_then(|v| v.as_array()) {
                        let decoded = decoded.iter().take(6).filter_map(|v| v.as_str()).collect::<Vec<_>>().join(" | ");
                        if !decoded.is_empty() { line.push_str(&format!(" {{IL: {decoded}}}")); }
                    }
                    rendered_methods.push(line);
                }
            }
            rendered_types.push(format!("• {full_name}{}", if rendered_methods.is_empty() { String::new() } else { format!(" — {}", rendered_methods.join(", ")) }));
        }
    }
    let types_text = if rendered_types.is_empty() { "Имена типов/методов не извлечены".to_owned() } else { rendered_types.join("\n") };
    Ok(format!(
        "PE / DLL АНАЛИЗ · RUST\n\nФайл: {file_name}\nАрхитектура: {}\nCLR/.NET runtime: {}\nИмя .NET-модуля: {}\nВерсия .NET metadata: {}\nПотоки metadata: {streams}\n.NET-типы: {}\n{types_text}\nСекции: {}\nБиблиотеки/импорты: {}\nЭкспорты: {}\n\nЭто статический анализ PE/.NET metadata. IL — ограниченный разбор поддерживаемых инструкций; неизвестные опкоды пропускаются. Это не исходный C#.",
        string("machine_name", "не определена"),
        if clr { "обнаружен" } else { "не обнаружен" },
        string("dotnet_module_name", "не найдено"), string("dotnet_metadata_version", "не найдена"),
        types.map_or(0, |v| v.len()), count("sections"), count("imports"), count("exports")
    ))
}

#[cfg(test)]
mod dll_summary_tests {
    use super::summarize_dll_report;
    #[test]
    fn formats_dotnet_method_details() {
        let json = r##"{"machine_name":"x86_64","clr_runtime_present":true,"dotnet_types":[{"namespace":"Demo","name":"Worker","methods":["Run"],"method_il_sizes":[12],"method_il_prefixes":["2A"],"method_il_instructions":[["ret"]]}],"sections":[{}]}"##;
        let output = summarize_dll_report(json, "Demo.dll").unwrap();
        assert!(output.contains("Demo.Worker — Run [IL: 12 байт] {bytes: 2A} {IL: ret}"));
        assert!(output.contains("Секции: 1"));
    }
    #[test]
    fn returns_structured_report_errors() {
        assert_eq!(summarize_dll_report(r#"{"error":"bad PE"}"#, "x.dll").unwrap_err(), "bad PE");
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDllReport(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, file_name: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let raw = env.get_string(&raw_json).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let name = env.get_string(&file_name).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        summarize_dll_report(&raw, &name)
    })();
    let output = result.unwrap_or_else(|e| format!("[BEBEBE_RUST_SUMMARY_ERROR] {e}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}



/// Formats resource ZIP export statistics for the Android UI.
pub fn summarize_resource_export(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid resource export report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) { return Err(error.to_owned()); }
    let files = report.get("files").and_then(|v| v.as_u64()).ok_or("Missing resource file count")?;
    let bytes = report.get("bytes").and_then(|v| v.as_u64()).ok_or("Missing resource byte count")?;
    Ok(format!(
        "ЭКСПОРТ РЕСУРСОВ ЗАВЕРШЁН · RUST CORE\n\nФайлов: {files}\nОбъём исходных данных: {} КБ\nZIP сохранён. Исполняемые файлы не включались.",
        bytes / 1024
    ))
}

#[cfg(test)]
mod resource_export_summary_tests {
    use super::summarize_resource_export;
    #[test]
    fn formats_export_counts() {
        let output = summarize_resource_export(r#"{"files":3,"bytes":4096}"#).unwrap();
        assert!(output.contains("Файлов: 3"));
        assert!(output.contains("Объём исходных данных: 4 КБ"));
    }
    #[test]
    fn rejects_error_and_incomplete_reports() {
        assert!(summarize_resource_export(r#"{"error":"zip failed"}"#).is_err());
        assert!(summarize_resource_export(r#"{"files":3}"#).is_err());
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeResourceExport(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let raw = env.get_string(&raw_json).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        summarize_resource_export(&raw)
    })();
    let output = result.unwrap_or_else(|e| format!("[BEBEBE_RUST_SUMMARY_ERROR] {e}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


/// Inspects a standalone Windows PE/DLL file without loading or executing it.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeInspectDll(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    dll_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let path = env.get_string(&dll_path)
            .map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let metadata = fs::metadata(&path).map_err(|e| format!("DLL file metadata: {e}"))?;
        const MAX_DLL_BYTES: u64 = 256 * 1024 * 1024;
        if !metadata.is_file() { return Err("Selected path is not a regular file".to_owned()); }
        if metadata.len() > MAX_DLL_BYTES {
            return Err(format!("DLL exceeds the 256 MiB inspection limit ({})", metadata.len()));
        }
        let bytes = fs::read(&path).map_err(|e| format!("DLL read failed: {e}"))?;
        let report = parse_pe_headers(&bytes)?;
        serde_json::to_string(&report).map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Extracts allowlisted non-executable resources through the Rust core.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeExtractArchive(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString, output_dir: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&archive_path).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&output_dir).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|d.and_then(|d|File::open(a).map_err(|e|e.to_string())
        .and_then(|file|extract_archive_all(file,Path::new(&d)))))
        .map(|files|serde_json::json!({"files":files}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeExtractResources(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
    output_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let archive_path = env.get_string(&archive_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let output_path = env.get_string(&output_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let count = extract_resources(File::open(archive_path).map_err(|e| e.to_string())?, Path::new(&output_path))?;
        serde_json::to_string(&serde_json::json!({ "extracted_files": count }))
            .map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

/// Creates the allowlisted resource ZIP on the Rust side.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateResourceZip(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    source_path: jni::objects::JString,
    output_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String, String> {
        let source = env.get_string(&source_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let output = env.get_string(&output_path).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let (files, bytes) = create_resource_zip(Path::new(&source), Path::new(&output))?;
        serde_json::to_string(&serde_json::json!({ "files": files, "bytes": bytes }))
            .map_err(|e| e.to_string())
    })();
    let output = result.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


/// Runs the bounded Rust module catalog inventory and writes CSV/HTML/TXT reports.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeModuleInventory(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&root_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| analyze_module_inventory(Path::new(&path)))
        .and_then(|summary| serde_json::to_string(&serde_json::json!({
            "json_scanned": summary.json_scanned,
            "java_scanned": summary.java_scanned,
            "catalog_items": summary.catalog_items,
            "matched_by_path": summary.matched_by_path,
            "matched_by_text_only": summary.matched_by_text_only,
            "no_evidence": summary.no_evidence,
            "premium_count": summary.premium_count,
            "hidden_count": summary.hidden_count
        })).map_err(|e| e.to_string()));
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}


pub fn write_combined_protection_report(root:&Path,report:&ProtectionScanReport,graph:&ClassGraphSummary)->Result<(),String>{
    let mut summary=format!(
        "СТАТИЧЕСКИЙ АНАЛИЗ ЗАЩИТЫ · RUST CORE\n\nCLASS разобрано: {}\nОшибок разбора: {}\nМетодов: {}\nПрямых вызовов: {}\nВнутренних связей методов: {}\nВнешних/неразрешённых ссылок: {}\nКандидатов точек входа по имени: {}\nИндекс методов ограничен 200 000: {}\n\nИНДИКАТОРЫ (эвристика по строкам constant pool)\n",
        report.classes_scanned,report.classes_with_parse_errors,graph.methods,graph.invocation_sites,
        graph.internal_method_links,graph.unresolved_method_links,graph.entry_point_candidates,graph.method_index_truncated
    );
    for indicator in &report.indicators{
        summary.push_str(&format!("{}: {} классов\n",indicator.category,indicator.matching_classes));
        if !indicator.matched_strings.is_empty(){summary.push_str(&format!("  Строки: {}\n",indicator.matched_strings.join(", ")));}
    }
    summary.push_str(&format!(
        "\nJVM CONTROL-FLOW COVERAGE (ограниченный структурный анализ)\nМетодов с Code: {}\nМетодов с неполным CFG: {}\nБазовых блоков: {}\nВетвлений: {} (условных: {})\nSwitch: {}\nНекорректных целей ветвления: {}\nЗаписей exception table: {} (валидных обработчиков: {})\nНекорректных диапазонов исключений: {}\nКонсервативных exception edges: {}\n",
        graph.methods_with_code, graph.methods_with_incomplete_cfg, graph.total_basic_blocks,
        graph.total_branches, graph.total_conditional_branches, graph.total_switches,
        graph.invalid_branch_targets, graph.total_exception_handlers, graph.valid_exception_handlers,
        graph.invalid_exception_ranges, graph.total_exception_edges
    ));
    summary.push_str(&format!(
        "\nJVM STACK-HEIGHT CHECK (ограниченный анализ потока управления)\nМетодов с полным анализом поддерживаемого подмножества: {}\nОбнаружено underflow: {}\nМаксимальная наблюдавшаяся высота: {}\n",
        graph.methods_with_complete_stack_analysis, graph.total_stack_underflows, graph.max_observed_stack_height
    ));
    summary.push_str("\nAPI-СЕМЕЙСТВА (прямые инструкции вызова)\n");
    for (family,count) in &graph.api_families{summary.push_str(&format!("{family}: {count}\n"));}
    summary.push_str("\nСозданы отчёты: asm_analysis.csv, protection_method_map.txt, protection_class_map.txt, protection_api_map.txt, protection_entry_points.txt, protection_coverage_report.txt.\n\nОграничения: статический анализ не доказывает достижимость или выполнение; рефлексия, bootstrap handles, динамическая генерация, DEX и native-код не анализируются полностью.\n");
    for limitation in &report.limitations{summary.push_str(&format!("\n• {limitation}"));}
    fs::write(root.join("protection_analysis_report.txt"),summary).map_err(|e|e.to_string())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeProtectionDirectory(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&root_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let root=Path::new(&path);
            let report=scan_class_directory_protection(root)?;
            let graph=analyze_class_directory_graph(root)?;
            write_combined_protection_report(root,&report,&graph)?;
            serde_json::to_string(&serde_json::json!({
                "classes_scanned":report.classes_scanned,
                "classes_with_parse_errors":report.classes_with_parse_errors,
                "indicators":report.indicators,
                "limitations":report.limitations,
                "graph":graph,
                "report_file":"protection_analysis_report.txt"
            })).map_err(|e|e.to_string())
        });
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}



#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSentinelClassBytes(
    env: jni::JNIEnv, _receiver: jni::objects::JObject
) -> jni::sys::jbyteArray {
    let bytes=minimal_sentinel_class_bytes();
    match env.byte_array_from_slice(&bytes){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeReadClassBytes(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, path: jni::objects::JString
) -> jni::sys::jbyteArray {
    let result=env.get_string(&path).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|read_class_bytes_bounded(Path::new(&p)));
    match result {
        Ok(bytes)=>match env.byte_array_from_slice(&bytes){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()},
        Err(_)=>std::ptr::null_mut(),
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeClassName(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, input: jni::objects::JByteArray
) -> jni::sys::jstring {
    let result=env.convert_byte_array(input).map_err(|e|e.to_string())
        .and_then(|bytes|inspect_class_structure(&bytes).map(|v|v.class_name));
    let out=result.unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCopyDecompilerFallback(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, relative: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&relative).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|copy_decompiler_fallback(Path::new(&a),&b)))
        .unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(result){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeWriteDecompilerJava(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, engine: jni::objects::JString,
    class_name: jni::objects::JString, source: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&engine).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&class_name).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let s=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|d.and_then(|d|s.and_then(|s|write_decompiler_java(Path::new(&a),&b,&d,&s)))))
        .unwrap_or_else(|e|format!("ERROR:{e}"));
    match env.new_string(result){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateClassIndexJar(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    source: jni::objects::JString, output: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&output).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|create_class_index_jar(Path::new(&a),Path::new(&b))))
        .map(|(files,bytes)|serde_json::json!({"files":files,"bytes":bytes}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateDirectoryZip(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    source: jni::objects::JString, output: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&source).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&output).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|create_directory_zip(Path::new(&a),Path::new(&b)))).map(|(files,bytes)|serde_json::json!({"files":files,"bytes":bytes}).to_string());
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCreateRecoveredProject(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|create_recovered_project(Path::new(&p)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeDirectory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&root).map(|v| v.to_string_lossy().into_owned()).map_err(|e| e.to_string())
        .and_then(|p| analyze_directory_reports(Path::new(&p)))
        .and_then(|v| serde_json::to_string(&v).map_err(|e| e.to_string()));
    let out = result.unwrap_or_else(|e| serde_json::json!({"error":e}).to_string());
    match env.new_string(out) { Ok(v)=>v.into_raw(), Err(_)=>std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCompareDirectories(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    first: jni::objects::JString, second: jni::objects::JString, report_dir: jni::objects::JString
) -> jni::sys::jstring {
    let a=env.get_string(&first).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let b=env.get_string(&second).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let d=env.get_string(&report_dir).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=a.and_then(|a|b.and_then(|b|d.and_then(|d|compare_directories(Path::new(&a),Path::new(&b),Path::new(&d)))))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeCompareDecompilerOutputs(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, root: jni::objects::JString
) -> jni::sys::jstring {
    let result=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string())
        .and_then(|p|compare_decompiler_outputs(Path::new(&p)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeListFiles(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, extension: jni::objects::JString
) -> jni::sys::jstring {
    let r=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let e=env.get_string(&extension).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=r.and_then(|r|e.and_then(|e|list_directory_files(Path::new(&r),&e)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSearchDirectory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    root: jni::objects::JString, query: jni::objects::JString
) -> jni::sys::jstring {
    let r=env.get_string(&root).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let q=env.get_string(&query).map(|v|v.to_string_lossy().into_owned()).map_err(|e|e.to_string());
    let result=r.and_then(|r|q.and_then(|q|search_directory_text(Path::new(&r),&q)))
        .and_then(|v|serde_json::to_string(&v).map_err(|e|e.to_string()));
    let out=result.unwrap_or_else(|e|serde_json::json!({"error":e}).to_string());
    match env.new_string(out){Ok(v)=>v.into_raw(),Err(_)=>std::ptr::null_mut()}
}

/// Produces a compact Rust-side JVM structure and protection summary for Android.
/// The report deliberately avoids returning full constant pools or bytecode.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeAnalyzeArchive(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    archive_path: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&archive_path)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| {
            let class_summary = inspect_archive_class_summary(File::open(&path).map_err(|e| e.to_string())?)?;
            let protection = scan_archive_protection(File::open(&path).map_err(|e| e.to_string())?)?;
            let dll_reports = inspect_archive_dlls(File::open(&path).map_err(|e| e.to_string())?)?;
            let mut manifest_value = serde_json::Value::Null;
            {
                let mut archive = zip::ZipArchive::new(File::open(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("ZIP open failed: {e}"))?;
                for index in 0..archive.len() {
                    let mut entry = archive.by_index(index).map_err(|e| e.to_string())?;
                    if !entry.is_dir() && entry.name().eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
                        if entry.size() <= 1024 * 1024 {
                            let mut text = String::new();
                            entry.take(1024 * 1024 + 1).read_to_string(&mut text)
                                .map_err(|e| format!("Manifest read failed: {e}"))?;
                            manifest_value = serde_json::to_value(parse_jar_manifest(&text))
                                .map_err(|e| e.to_string())?;
                        } else {
                            manifest_value = serde_json::json!({"error":"Manifest exceeds 1 MiB limit"});
                        }
                        break;
                    }
                }
            }
            let mut report = serde_json::to_value(class_summary).map_err(|e| e.to_string())?;
            if let Some(object) = report.as_object_mut() {
                object.insert("protection_scan".to_owned(), serde_json::to_value(protection).map_err(|e| e.to_string())?);
                object.insert("protection_scan_limitation".to_owned(), serde_json::json!("Индикаторы эвристические и не доказывают наличие или отсутствие защиты."));
                object.insert("embedded_dlls".to_owned(), serde_json::to_value(dll_reports).map_err(|e| e.to_string())?);
                object.insert("jar_manifest".to_owned(), manifest_value);
            }
            serde_json::to_string(&report).map_err(|e| e.to_string())
        });
    let output = result.unwrap_or_else(|error| serde_json::json!({"error": error}).to_string());
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}


/// Formats a bounded summary of files extracted by the Rust resource extractor.
pub fn summarize_resource_extraction(root: &Path, source_name: &str, extracted: u64) -> Result<String, String> {
    if extracted == 0 { return Err("No supported resources were extracted".to_owned()); }
    let mut pending = vec![root.to_path_buf()];
    let mut total_bytes = 0u64;
    let mut visited = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).map_err(|e| format!("Read resource directory: {e}"))? {
            visited += 1;
            if visited > 100_000 { return Err("Resource tree exceeds 100000 entries".to_owned()); }
            let entry = entry.map_err(|e| format!("Read resource entry: {e}"))?;
            let kind = entry.file_type().map_err(|e| format!("Inspect resource entry: {e}"))?;
            if kind.is_symlink() { continue; }
            if kind.is_dir() { pending.push(entry.path()); }
            else if kind.is_file() { total_bytes = total_bytes.saturating_add(entry.metadata().map_err(|e| e.to_string())?.len()); }
        }
    }
    Ok(format!("ИЗВЛЕЧЕНИЕ РЕСУРСОВ ЗАВЕРШЕНО · RUST CORE\n\nИсточник: {source_name}\nИзвлечено файлов данных: {extracted}\nОбъём: {} КБ\n\nRust использовал allowlist обычных ресурсов и проверку путей назначения.\nCLASS, DEX, JAR, APK, DLL, SO и другие исполняемые файлы не экспортируются.\nЗащита, лицензирование и проверки целостности не обходятся.", total_bytes / 1024))
}
/// Validates the structured result from Rust archive extraction and returns its file count.
pub fn validate_archive_extraction_result(raw_json: &str) -> Result<usize, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid archive extraction report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) { return Err(error.to_owned()); }
    let files = report.get("files").and_then(|value| value.as_u64())
        .ok_or("Missing archive extraction file count")?;
    let files = usize::try_from(files).map_err(|_| "Archive extraction file count is out of range")?;
    if files == 0 { return Err("В выбранном файле не найдено записей ZIP. Проверь, что выбран исходный .jar/.apk/.zip.".to_owned()); }
    Ok(files)
}

#[cfg(test)]
mod archive_extraction_result_tests {
    use super::validate_archive_extraction_result;
    #[test] fn accepts_positive_file_count() { assert_eq!(validate_archive_extraction_result(r#"{"files":12}"#).unwrap(), 12); }
    #[test] fn rejects_errors_missing_counts_and_empty_archives() {
        assert!(validate_archive_extraction_result(r#"{"error":"bad zip"}"#).is_err());
        assert!(validate_archive_extraction_result(r#"{"files":0}"#).is_err());
        assert!(validate_archive_extraction_result(r#"{"files":"12"}"#).is_err());
        assert!(validate_archive_extraction_result("no json").is_err());
    }
}
/// Validates the structured result from Rust resource extraction and returns its file count.
pub fn validate_resource_extraction_result(raw_json: &str) -> Result<usize, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid resource extraction report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("extracted_files").and_then(|value| value.as_u64())
        .ok_or("Missing resource extraction file count")?;
    let files = usize::try_from(files).map_err(|_| "Resource extraction file count is out of range")?;
    if files == 0 {
        return Err("Не найдено поддерживаемых файлов ресурсов (изображений, JSON, XML, конфигов, шрифтов или аудио).".to_owned());
    }
    Ok(files)
}

#[cfg(test)]
mod resource_extraction_result_validation_tests {
    use super::validate_resource_extraction_result;

    #[test]
    fn accepts_positive_resource_file_count() {
        assert_eq!(validate_resource_extraction_result(r#"{"extracted_files":7}"#).unwrap(), 7);
    }

    #[test]
    fn rejects_errors_missing_counts_and_empty_results() {
        assert!(validate_resource_extraction_result(r#"{"error":"bad archive"}"#).is_err());
        assert!(validate_resource_extraction_result(r#"{"extracted_files":0}"#).is_err());
        assert!(validate_resource_extraction_result(r#"{"extracted_files":"7"}"#).is_err());
        assert!(validate_resource_extraction_result("not json").is_err());
    }
}

/// Validates and formats the decompiler-output comparison statistics.
pub fn summarize_decompiler_comparison(raw_json: &str) -> Result<(usize, usize), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid decompiler comparison result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let count = |key: &str| -> Result<usize, String> {
        let value = report.get(key).and_then(|value| value.as_u64())
            .ok_or_else(|| format!("Missing or invalid decompiler comparison field: {key}"))?;
        usize::try_from(value).map_err(|_| format!("Decompiler comparison field out of range: {key}"))
    };
    Ok((count("best_count")?, count("comparison_rows")?))
}

#[cfg(test)]
mod decompiler_comparison_summary_tests {
    use super::summarize_decompiler_comparison;

    #[test]
    fn extracts_comparison_counts() {
        assert_eq!(
            summarize_decompiler_comparison(r#"{"best_count":7,"comparison_rows":9,"cfr_java_count":8}"#).unwrap(),
            (7, 9)
        );
    }

    #[test]
    fn rejects_errors_and_invalid_counts() {
        assert!(summarize_decompiler_comparison(r#"{"error":"compare failed"}"#).is_err());
        assert!(summarize_decompiler_comparison(r#"{"best_count":7}"#).is_err());
        assert!(summarize_decompiler_comparison(r#"{"best_count":-1,"comparison_rows":9}"#).is_err());
        assert!(summarize_decompiler_comparison("invalid").is_err());
    }
}

/// Validates the result of building the Procyon CLASS index archive.
pub fn validate_class_index_result(raw_json: &str) -> Result<(usize, u64), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid CLASS index result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("files").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid CLASS index file count")?;
    let bytes = report.get("bytes").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid CLASS index byte count")?;
    Ok((
        usize::try_from(files).map_err(|_| "CLASS index file count out of range")?,
        bytes,
    ))
}

#[cfg(test)]
mod class_index_result_tests {
    use super::validate_class_index_result;

    #[test]
    fn validates_class_index_counts() {
        assert_eq!(
            validate_class_index_result(r#"{"files":12,"bytes":4096}"#).unwrap(),
            (12, 4096)
        );
        assert_eq!(
            validate_class_index_result(r#"{"files":0,"bytes":0}"#).unwrap(),
            (0, 0)
        );
    }

    #[test]
    fn rejects_class_index_errors_and_invalid_fields() {
        assert!(validate_class_index_result(r#"{"error":"index failed"}"#).is_err());
        assert!(validate_class_index_result(r#"{"files":12}"#).is_err());
        assert!(validate_class_index_result(r#"{"files":-1,"bytes":4}"#).is_err());
        assert!(validate_class_index_result("invalid").is_err());
    }
}

/// Validates and extracts the human-readable directory comparison report.
pub fn summarize_directory_comparison(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory comparison result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "Missing directory comparison report".to_owned())
}

#[cfg(test)]
mod directory_comparison_summary_tests {
    use super::summarize_directory_comparison;

    #[test]
    fn extracts_comparison_report() {
        assert_eq!(
            summarize_directory_comparison(r#"{"report":"Добавлено: 2"}"#).unwrap(),
            "Добавлено: 2"
        );
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_directory_comparison(r#"{"error":"compare failed"}"#).is_err());
        assert!(summarize_directory_comparison(r#"{"files":2}"#).is_err());
        assert!(summarize_directory_comparison("invalid").is_err());
    }
}

/// Extracts bounded CLASS graph counters from the protection-analysis response.
pub fn summarize_protection_graph(raw_json: &str, fallback_class_count: usize) -> Result<(usize, usize), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid protection graph result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let Some(graph) = report.get("graph").and_then(serde_json::Value::as_object) else {
        return Ok((0, fallback_class_count));
    };
    let counter = |key: &str, fallback: usize| -> Result<usize, String> {
        match graph.get(key) {
            None | Some(serde_json::Value::Null) => Ok(fallback),
            Some(value) => {
                let number = value.as_u64()
                    .ok_or_else(|| format!("Invalid protection graph counter: {key}"))?;
                usize::try_from(number)
                    .map_err(|_| format!("Protection graph counter out of range: {key}"))
            }
        }
    };
    let parsed = counter("classes_parsed", 0)?;
    let errors = counter("classes_with_errors", fallback_class_count.saturating_sub(parsed))?;
    Ok((parsed, errors))
}

#[cfg(test)]
mod protection_graph_summary_tests {
    use super::summarize_protection_graph;

    #[test]
    fn extracts_graph_counters() {
        assert_eq!(
            summarize_protection_graph(r#"{"graph":{"classes_parsed":8,"classes_with_errors":2}}"#, 10).unwrap(),
            (8, 2)
        );
    }

    #[test]
    fn applies_existing_missing_graph_fallbacks() {
        assert_eq!(summarize_protection_graph(r#"{"graph":{"classes_parsed":3}}"#, 7).unwrap(), (3, 4));
        assert_eq!(summarize_protection_graph(r#"{"report":"no graph"}"#, 7).unwrap(), (0, 7));
    }

    #[test]
    fn rejects_errors_and_malformed_counters() {
        assert!(summarize_protection_graph(r#"{"error":"scan failed"}"#, 7).is_err());
        assert!(summarize_protection_graph(r#"{"graph":{"classes_parsed":-1}}"#, 7).is_err());
        assert!(summarize_protection_graph("invalid", 7).is_err());
    }
}

/// Validates the structured result of the Rust protection-analysis pipeline.
pub fn validate_protection_analysis_result(raw_json: &str) -> Result<(), String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid protection analysis result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    report.get("classes_scanned").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid classes_scanned")?;
    report.get("classes_with_parse_errors").and_then(|value| value.as_u64())
        .ok_or("Missing or invalid classes_with_parse_errors")?;
    if !report.get("graph").map(serde_json::Value::is_object).unwrap_or(false) {
        return Err("Missing protection-analysis graph".to_owned());
    }
    if report.get("report_file").and_then(|value| value.as_str())
        != Some("protection_analysis_report.txt") {
        return Err("Missing protection-analysis report file".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod entry_point_candidate_tests {
    use super::is_entry_point_name_candidate;

    #[test]
    fn recognizes_common_launch_and_lifecycle_names() {
        for name in ["main", "premain", "agentmain", "onInitialize", "onEnable", "onDisable", "onCreate"] {
            assert!(is_entry_point_name_candidate(name), "{name}");
        }
    }

    #[test]
    fn excludes_initializers_and_generic_init_name() {
        for name in ["<init>", "<clinit>", "init", "run", "start"] {
            assert!(!is_entry_point_name_candidate(name), "{name}");
        }
    }
}

#[cfg(test)]
mod invocation_family_classification_tests {
    use super::classify_invocation_family;

    #[test]
    fn recognizes_native_loading_only_on_runtime_owners() {
        assert_eq!(classify_invocation_family("java/lang/System", "loadLibrary"), "native loading");
        assert_eq!(classify_invocation_family("java/lang/Runtime", "load"), "native loading");
        assert_eq!(classify_invocation_family("com/example/PluginLoader", "load"), "other");
        assert_eq!(classify_invocation_family("com/example/Assets", "load"), "other");
    }

    #[test]
    fn keeps_other_protection_api_families_classified() {
        assert_eq!(classify_invocation_family("java/lang/ClassLoader", "loadClass"), "dynamic loading");
        assert_eq!(classify_invocation_family("java/lang/reflect/Method", "invoke"), "reflection/dynamic");
        assert_eq!(classify_invocation_family("javax/crypto/Cipher", "getInstance"), "cryptography");
        assert_eq!(classify_invocation_family("java/net/Socket", "connect"), "network");
    }
}

#[cfg(test)]
mod protection_analysis_validation_tests {
    use super::validate_protection_analysis_result;

    #[test]
    fn accepts_complete_protection_result() {
        let raw = r#"{"classes_scanned":12,"classes_with_parse_errors":1,"graph":{},"report_file":"protection_analysis_report.txt"}"#;
        assert!(validate_protection_analysis_result(raw).is_ok());
    }

    #[test]
    fn rejects_errors_and_incomplete_results() {
        assert!(validate_protection_analysis_result(r#"{"error":"scan failed"}"#).is_err());
        assert!(validate_protection_analysis_result(r#"{"classes_scanned":12}"#).is_err());
        assert!(validate_protection_analysis_result("invalid").is_err());
    }
}

/// Validates and formats the recovered-project creation result.
pub fn summarize_recovered_project(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid recovery result: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let summary = report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or("Missing recovered-project report")?;
    Ok(format!("{summary}\\n\\nПроект включён в следующий экспорт ZIP."))
}

#[cfg(test)]
mod recovered_project_summary_tests {
    use super::summarize_recovered_project;

    #[test]
    fn formats_recovery_report() {
        let summary = summarize_recovered_project(r#"{"report":"Проект создан"}"#).unwrap();
        assert_eq!(summary, "Проект создан\\n\\nПроект включён в следующий экспорт ZIP.");
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_recovered_project(r#"{"error":"copy failed"}"#).is_err());
        assert!(summarize_recovered_project(r#"{"java_files":3}"#).is_err());
        assert!(summarize_recovered_project("invalid").is_err());
    }
}

/// Formats the bounded directory-search result for the Android UI.
pub fn summarize_directory_search(raw_json: &str, query: &str) -> Result<String, String> {
    let matches: Vec<String> = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory search result: {e}"))?;
    let details = if matches.is_empty() {
        "Совпадений нет.".to_owned()
    } else {
        matches.join("\n")
    };
    Ok(format!("Поиск: {query}\nНайдено: {}\n\n{details}", matches.len()))
}

#[cfg(test)]
mod directory_search_summary_tests {
    use super::summarize_directory_search;

    #[test]
    fn formats_search_matches_and_empty_results() {
        assert_eq!(
            summarize_directory_search(r#"["src/A.java","src/B.java"]"#, "needle").unwrap(),
            "Поиск: needle\nНайдено: 2\n\nsrc/A.java\nsrc/B.java"
        );
        assert_eq!(
            summarize_directory_search("[]", "needle").unwrap(),
            "Поиск: needle\nНайдено: 0\n\nСовпадений нет."
        );
    }

    #[test]
    fn rejects_invalid_search_payloads() {
        assert!(summarize_directory_search(r#"{"error":"search failed"}"#, "x").is_err());
        assert!(summarize_directory_search(r#"[1,"path"]"#, "x").is_err());
        assert!(summarize_directory_search("invalid", "x").is_err());
    }
}

/// Validates and formats the directory analysis response for the Android UI.
pub fn summarize_directory_analysis(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory analysis report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let summary = report.get("report").and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or("Missing directory analysis summary")?;
    Ok(format!("{summary}\\n\\nЗависимости: dependency_report.txt"))
}

#[cfg(test)]
mod directory_analysis_summary_tests {
    use super::summarize_directory_analysis;

    #[test]
    fn returns_rust_directory_report() {
        let summary = summarize_directory_analysis(r#"{"report":"Файлов: 12"}"#).unwrap();
        assert_eq!(summary, "Файлов: 12\\n\\nЗависимости: dependency_report.txt");
    }

    #[test]
    fn rejects_errors_and_missing_report() {
        assert!(summarize_directory_analysis(r#"{"error":"scan failed"}"#).is_err());
        assert!(summarize_directory_analysis(r#"{"files":12}"#).is_err());
        assert!(summarize_directory_analysis("invalid").is_err());
    }
}

/// Formats the bounded module inventory result in Rust instead of the Android UI layer.
pub fn summarize_module_inventory(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid module inventory report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|value| value.as_str()) {
        return Err(error.to_owned());
    }
    let count = |key: &str| -> Result<u64, String> {
        report.get(key).and_then(|value| value.as_u64())
            .ok_or_else(|| format!("Missing or invalid module inventory field: {key}"))
    };
    let total = count("catalog_items")?;
    let path_matches = count("matched_by_path")?;
    let text_matches = count("matched_by_text_only")?;
    let no_evidence = count("no_evidence")?;
    let json_scanned = count("json_scanned")?;
    let java_scanned = count("java_scanned")?;
    Ok(format!(
        "СТАТИЧЕСКАЯ ИНВЕНТАРИЗАЦИЯ МОДУЛЕЙ · RUST CORE\\n\\nЗаписей каталога: {total}\\nJSON-файлов просмотрено: {json_scanned}\\nJava-файлов просмотрено: {java_scanned}\\nСовпадений в путях: {path_matches}\\nТекстовых упоминаний: {text_matches}\\nБез статических совпадений: {no_evidence}\\n\\nСозданы module_categories_report.txt, module_inventory.csv и module_inventory.html.\\nСовпадения по именам не доказывают наличие или работоспособность реализации."
    ))
}

#[cfg(test)]
mod module_inventory_summary_tests {
    use super::summarize_module_inventory;

    #[test]
    fn formats_inventory_counts() {
        let raw = r#"{"catalog_items":8,"matched_by_path":3,"matched_by_text_only":2,"no_evidence":3,"json_scanned":14,"java_scanned":5}"#;
        let summary = summarize_module_inventory(raw).unwrap();
        assert!(summary.contains("Записей каталога: 8"));
        assert!(summary.contains("Java-файлов просмотрено: 5"));
    }

    #[test]
    fn rejects_errors_and_missing_fields() {
        assert!(summarize_module_inventory(r#"{"error":"scan failed"}"#).is_err());
        assert!(summarize_module_inventory(r#"{"catalog_items":1}"#).is_err());
        assert!(summarize_module_inventory("invalid").is_err());
    }
}

/// Formats the result returned by the Rust directory ZIP exporter.
pub fn summarize_directory_export(raw_json: &str) -> Result<String, String> {
    let report: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid directory export report: {e}"))?;
    if let Some(error) = report.get("error").and_then(|v| v.as_str()) {
        return Err(error.to_owned());
    }
    let files = report.get("files").and_then(|v| v.as_u64())
        .ok_or("Missing directory export file count")?;
    let bytes = report.get("bytes").and_then(|v| v.as_u64())
        .ok_or("Missing directory export byte count")?;
    Ok(format!(
        "ЭКСПОРТ ЗАВЕРШЁН · RUST CORE\\n\\nФайлов в ZIP: {files}\\nЗаписано данных: {} МБ\\n\\nАрхив сохранён.",
        bytes / 1024 / 1024
    ))
}

#[cfg(test)]
mod resource_extraction_summary_tests {
    use super::summarize_resource_extraction;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};
    #[test]
    fn summarizes_nested_resource_files() {
        let root = std::env::temp_dir().join(format!("bebebe-resource-summary-{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested").join("image.bin"), [0u8; 2048]).unwrap();
        let report = summarize_resource_extraction(&root, "sample.zip", 1).unwrap();
        assert!(report.contains("Источник: sample.zip"));
        assert!(report.contains("Объём: 2 КБ"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rejects_empty_resource_extraction() {
        assert!(summarize_resource_extraction(std::path::Path::new("."), "sample.zip", 0).is_err());
    }
}
#[cfg(test)]
mod directory_export_summary_tests {
    use super::summarize_directory_export;

    #[test]
    fn formats_directory_export_counts() {
        let output = summarize_directory_export(r#"{"files":7,"bytes":3145728}"#).unwrap();
        assert!(output.contains("Файлов в ZIP: 7"));
        assert!(output.contains("Записано данных: 3 МБ"));
    }

    #[test]
    fn rejects_directory_export_errors_and_missing_fields() {
        assert!(summarize_directory_export(r#"{"error":"zip failed"}"#).is_err());
        assert!(summarize_directory_export(r#"{"files":7}"#).is_err());
        assert!(summarize_directory_export("not json").is_err());
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeResourceExtraction(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    root: jni::objects::JString,
    source_name: jni::objects::JString,
    extracted: jni::sys::jlong,
) -> jni::sys::jstring {
    let result = env.get_string(&root)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|path| env.get_string(&source_name)
            .map(|value| value.to_string_lossy().into_owned())
            .map_err(|error| error.to_string())
            .and_then(|name| summarize_resource_extraction(Path::new(&path), &name, extracted.max(0) as u64)));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateArchiveExtraction(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_archive_extraction_result(&raw));
    let output = result.map(|count| count.to_string())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateResourceExtraction(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_resource_extraction_result(&raw));
    let output = result.map(|count| count.to_string())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDecompilerComparison(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_decompiler_comparison(&raw));
    let output = match result {
        Ok((best, rows)) => format!("{best},{rows}"),
        Err(error) => format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"),
    };
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateClassIndexResult(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_class_index_result(&raw));
    let output = result.map(|(files, bytes)| format!("{files},{bytes}"))
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryComparison(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_directory_comparison(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeProtectionGraph(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, fallback_class_count: jni::sys::jint
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|raw| {
            let fallback = usize::try_from(fallback_class_count.max(0))
                .map_err(|_| "Invalid fallback CLASS count".to_owned())?;
            summarize_protection_graph(&raw, fallback)
        });
    let output = result.map(|(parsed, errors)| format!("{parsed},{errors}"))
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_GRAPH_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeValidateProtectionAnalysis(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| validate_protection_analysis_result(&raw));
    let output = result.map(|_| "OK".to_owned())
        .unwrap_or_else(|error| format!("[BEBEBE_RUST_VALIDATION_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeRecoveredProject(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_recovered_project(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectorySearch(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString, query: jni::objects::JString
) -> jni::sys::jstring {
    let raw = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string());
    let term = env.get_string(&query).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string());
    let result = raw.and_then(|raw| term.and_then(|term| summarize_directory_search(&raw, &term)));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SEARCH_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryAnalysis(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_directory_analysis(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeModuleInventory(
    mut env: jni::JNIEnv, _receiver: jni::objects::JObject, raw_json: jni::objects::JString
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json).map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string()).and_then(|raw| summarize_module_inventory(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) { Ok(value) => value.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_bebebe_x_RustBridge_nativeSummarizeDirectoryExport(
    mut env: jni::JNIEnv,
    _receiver: jni::objects::JObject,
    raw_json: jni::objects::JString,
) -> jni::sys::jstring {
    let result = env.get_string(&raw_json)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| error.to_string())
        .and_then(|raw| summarize_directory_export(&raw));
    let output = result.unwrap_or_else(|error| format!("[BEBEBE_RUST_SUMMARY_ERROR] {error}"));
    match env.new_string(output) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
