# BEBEBE X Rust core

This is the first migration layer for BEBEBE X. It is deliberately additive:
the existing Android app and CFR, Vineflower, and Procyon remain untouched while
the Rust core is validated.

## Current primitives

- Read-only ZIP/JAR inventory with entry and uncompressed-size limits.
- Archive path traversal checks.
- Allowlist for non-executable resource candidates.
- Rust/JNI resource extraction with path traversal checks, canonical-parent validation, a 20,000-entry cap, and a 512 MiB aggregate output limit.
- Rust/JNI ZIP creation for exported resources; it recursively includes only allowlisted files, skips symbolic links, and applies the same entry and size limits.
- JVM CLASS header/version parser and bounded constant-pool string extraction.
- Archive-wide JVM CLASS structural inspection without extraction, including class/superclass names, interfaces, field and method declarations (names, descriptors, access flags), field constant-value indices, generic signatures, declared exceptions, attribute names, and Code-attribute sizes.
- Symbolic constant-pool method/field reference inventory, explicitly distinguished from a bytecode call graph.
- PE/COFF header and section inspection for Windows DLL files, including architecture, subsystem, DLL flag, and CLR runtime-directory presence.
- PE import-library/function and named-export inventory, with bounded directory traversal.
- DLL discovery and PE-header inspection inside ZIP/JAR archives.
- ZIP/JAR inventory counts for embedded DLL files.
- JAR manifest main-attribute parser, including folded continuation lines.
- Detection of nested ZIP/JAR files in archive inventories.
- JSON-serializable inspection report structures.
- Static JVM CLASS constant-pool indicator scan for reflection, dynamic loading, debugger/runtime checks, integrity/digest, crypto, native linkage, and network API strings.
- Plain-text protection indicator report with explicit heuristic limitations.

## Safety and scope

The core does not execute archive contents, patch bytecode, remove protections,
or bypass licensing. Native machine-code analysis and full JVM bytecode semantics are
not implemented yet. DEX is outside the current product scope. CFR, Vineflower, and Procyon remain the selected
decompilers and will be integrated through the Android host bridge in a later
migration step.

## Local validation

From this directory run:

```sh
cargo test
```

Android packaging is intentionally not switched over until the native bridge,
UI, and device-side regression tests are ready. This avoids replacing the
working APK with an incomplete port.


## Android JNI integration

The Android build compiles this crate as `libbebebe_x_core.so` for
`arm64-v8a`, `armeabi-v7a`, and `x86_64`. The Kotlin
`RustBridge` exposes a version smoke test and a read-only archive inventory
entry point. During archive import, the app passes its temporary seekable ZIP
copy to Rust; the inventory is saved as
`rust_archive_inventory.json` in the result directory. If native loading or
inspection fails, the error is recorded and the existing Java processing
continues. CFR, Vineflower, and Procyon remain the Java decompilers.


The Android import path now also calls `nativeAnalyzeArchive`. Rust performs
bounded structural parsing of JVM CLASS entries and returns a compact JSON
summary: parsed/error counts, declared method/field totals, symbolic method
reference totals, class major-version distribution, a capped sample of class
names, and heuristic protection indicators. The app writes this to
`rust_class_analysis.json`. This is separate from the Java decompiler output;
it does not execute bytecode or claim to prove that protection mechanisms are
active. DEX is counted in the archive inventory but is not parsed by this
analysis.


The Android Rust analysis JSON also includes bounded metadata for embedded
Windows DLLs (PE machine, architecture, sections, imports/exports when present,
and parser warnings) and the main attributes from `META-INF/MANIFEST.MF`.
Manifest reads are limited to 1 MiB. DLL inspection uses the core's per-file
and aggregate uncompressed-size limits. This is static metadata inspection:
it does not load DLLs, execute code, or establish whether a component is used.


## Resource extraction and export on Android

The Android resource workflow now routes both stages through the Rust JNI bridge:

- `nativeExtractResources` copies only allowlisted, non-executable resources from a selected archive into the app-private export directory.
- `nativeCreateResourceZip` builds the ZIP from that directory in Rust. The Kotlin layer only streams the finished temporary ZIP to the user-selected Storage Access Framework destination.

The Rust ZIP writer skips symbolic links, rejects paths outside the canonical source directory, caps the file count at 20,000 and the aggregate uncompressed data at 512 MiB. The output contains ordinary resource files only; bytecode, native libraries, APKs and nested archives are excluded by the allowlist.


## Module catalog inventory on Android

The module inventory button now calls `nativeAnalyzeModuleInventory` through JNI.
Rust scans bounded JSON catalogs and Java files from the CFR, Vineflower and
Procyon output directories, then writes `module_categories_report.txt`,
`module_inventory.csv` and searchable `module_inventory.html`.

Limits are 10,000 JSON files (5 MiB each), 20,000 Java files (2 MiB each),
with at most five evidence paths per catalog entry. Symlinks are skipped while
walking directories. Catalog names are matched statically against Java paths
and text. The legacy keyword-based category hints (Combat, Misc, Movement,
Player, Render, World, Exploit and Utility) are also retained in the text
report. A match is not proof of an implemented or active feature. Obfuscation,
dynamic registration and different naming can cause false negatives. The JNI
response contains aggregate counters only, keeping large entry lists out of the
Kotlin heap.


## Protection indicators over extracted CLASS files

Android now invokes `nativeAnalyzeProtectionDirectory` before the existing
ASM-based detailed method analysis. Rust writes `protection_rust_report.txt`
using bounded constant-pool string inspection (up to 20,000 CLASS files,
8 MiB per file, 512 MiB total). It reports heuristic indicators and short or
ambiguous class filenames. This Rust report is intentionally separate from
the existing ASM call graph, bootstrap-handle and entry-point reports; it does
not claim to replace bytecode instruction analysis. JNI returns only aggregate
counts and the report filename, not the full findings list.


## Rust-owned directory operations

Android now delegates the following operations through JNI:
- Directory statistics and dependency inventory, including bounded Java source estimates.
- Case-insensitive text search over bounded regular files.
- Directory comparison using streaming SHA-256 digests.
- Full result ZIP creation (up to 20,000 files / 512 MiB).
- Full ZIP/JAR/APK extraction (up to 20,000 entries / 512 MiB), with traversal checks,
  symlink-entry rejection, duplicate-file refusal and create-new output files.

The Android layer still obtains user-selected URIs and copies data through the
Storage Access Framework. Those platform operations remain Kotlin glue; archive
walking, content inspection, comparison and ZIP construction/extraction are Rust.
Directory comparison and export skip symbolic links. Filesystem race resistance
depends on the platform filesystem; this is not a claim of race-free extraction.


## JVM invocation analysis

The former Kotlin ASM structural stage and protection analysis now run in Rust.
The Rust parser validates CLASS structures, reads method declarations and
decodes direct JVM invoke instructions into method-level call edges. It writes
`asm_analysis.csv`, `protection_method_map.txt`, `protection_class_map.txt`,
`protection_api_map.txt`, `protection_entry_points.txt` and
`protection_coverage_report.txt`.

This is a purpose-built bounded parser, not a full ASM replacement: it does
not model control-flow reachability, fully resolve bootstrap method handles,
reflection, dynamically generated code, DEX or native instructions. Entry
points are name-based candidates only. Direct invocation links do not prove
that a method is reachable or executed.


## Decompiler result comparison

CFR, Vineflower and Procyon still run in their Android-compatible integrations.
Rust now enumerates each engine's Java outputs, scores the source text using
non-empty lines, approximate type declarations and known decompiler warning
phrases, then writes `engine_comparison.csv` and copies the selected source
into `decompiled_best`. This remains a heuristic quality ranking, not proof
that the selected source is semantically correct or compilable.


## File listing and recovered project generation

Result-tree enumeration is provided by the bounded Rust directory walker and
used by the Android UI for file lists and decompiler inputs. The recovered
Gradle project scaffold is also assembled by Rust: it copies the selected
best Java sources, JAR dependencies, allowlisted directory trees used as
assets/payload, and writes the Gradle files, manifest, workflow and recovery
report. Copying is limited to 20,000 files and 512 MiB. The result remains a
reconstruction scaffold, not a byte-for-byte recovery of the original project.


## Rust decompiler file operations

CFR and Procyon remain the decompiler engines, but their emitted Java source
is now routed and written by Rust. Rust derives a safe relative path from the
package declaration and class name, rejects paths escaping the engine output
directory, and refuses to follow an existing final-component symlink. Procyon's
class-index JAR is also built by Rust with CLASS-only entries and bounded input.
When Procyon cannot decompile a class, Rust performs the bounded fallback copy
from Vineflower or CFR output. Vineflower's own output saver remains part of
Vineflower's Java API integration.

The Android/Kotlin layer remains responsible for invoking the three Java
decompiler libraries, Android document-picker/Storage Access Framework access,
progress display, and platform lifecycle. These are platform or third-party
library boundaries rather than archive-analysis logic.


The module inventory bounds catalog fields (names 256 bytes, categories 128 bytes,
descriptions 4 KiB) and uses a multi-pattern matcher for path/name and Java
text evidence instead of rescanning every catalog entry against every file.
The JVM method index is capped at 200,000 signatures; the report records when
that cap is reached so internal-link counts are not misread as complete.


The combined `protection_analysis_report.txt` is assembled by Rust from the
constant-pool indicator scan and the direct-invocation graph. Kotlin only
invokes the JNI operation and displays the generated report.


Procyon's target CLASS input is read through Rust with a 16 MiB per-file cap,
JVM magic validation, and a bounded read that also detects a file growing
during the operation. This prevents the previous unbounded Kotlin
`readBytes()` path from allocating arbitrarily large class files.
