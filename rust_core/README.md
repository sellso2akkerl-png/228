# BEBEBE X Rust core

This is the first migration layer for BEBEBE X. It is deliberately additive:
the existing Android app and CFR, Vineflower, and Procyon remain untouched while
the Rust core is validated.

## Current primitives

- Read-only ZIP/JAR inventory with entry and uncompressed-size limits.
- Archive path traversal checks.
- Allowlist for non-executable resource candidates.
- JVM CLASS header/version parser and bounded constant-pool string extraction.
- DEX header validation and DEX-header inventory inside ZIP/JAR archives.
- JSON-serializable inspection report structures.
- Static JVM CLASS constant-pool indicator scan for reflection, dynamic loading, debugger/runtime checks, integrity/digest, crypto, native linkage, and network API strings.
- Plain-text protection indicator report with explicit heuristic limitations.

## Safety and scope

The core does not execute archive contents, patch bytecode, remove protections,
or bypass licensing. DEX/native code analysis and full bytecode analysis are
not implemented yet. CFR, Vineflower, and Procyon remain the selected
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
