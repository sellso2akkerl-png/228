package com.bebebe.x

/**
 * Minimal JNI bridge to the read-only Rust core.
 * The native library is packaged by the Android build workflow.
 */
object RustBridge {
    init {
        System.loadLibrary("bebebe_x_core")
    }

    external fun nativeVersion(): String

    external fun nativeInspectArchive(archivePath: String): String

    external fun nativeAnalyzeArchive(archivePath: String): String

    external fun nativeExtractResources(archivePath: String, outputDirectory: String): String

    external fun nativeCreateResourceZip(sourceDirectory: String, outputZip: String): String

    external fun nativeAnalyzeModuleInventory(resultDirectory: String): String

    external fun nativeAnalyzeProtectionDirectory(resultDirectory: String): String
}
