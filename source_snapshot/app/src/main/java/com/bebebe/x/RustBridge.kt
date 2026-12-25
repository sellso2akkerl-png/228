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

    external fun nativeReadTextFile(filePath: String): String

    external fun nativeInspectArchive(archivePath: String): String

    external fun nativeInspectDll(dllPath: String): String

    external fun nativeSummarizeDllReport(rawJson: String, fileName: String): String

    external fun nativeSummarizeResourceExport(rawJson: String): String

    external fun nativeSummarizeResourceExtraction(root: String, sourceName: String, extracted: Long): String

    external fun nativeSummarizeDirectoryExport(rawJson: String): String

    external fun nativeValidateArchiveExtraction(rawJson: String): String

    external fun nativeValidateResourceExtraction(rawJson: String): String

    external fun nativeAnalyzeArchive(archivePath: String): String

    external fun nativeExtractResources(archivePath: String, outputDirectory: String): String

    external fun nativeExtractArchive(archivePath: String, outputDirectory: String): String

    external fun nativeCreateResourceZip(sourceDirectory: String, outputZip: String): String

    external fun nativeAnalyzeModuleInventory(resultDirectory: String): String

    external fun nativeSummarizeModuleInventory(rawJson: String): String

    external fun nativeAnalyzeProtectionDirectory(resultDirectory: String): String
    external fun nativeValidateProtectionAnalysis(rawJson: String): String
    external fun nativeSummarizeProtectionGraph(rawJson: String, fallbackClassCount: Int): String
    external fun nativeAnalyzeDirectory(resultDirectory: String): String

    external fun nativeSummarizeDirectoryAnalysis(rawJson: String): String

    external fun nativeCompareDirectories(firstDirectory: String, secondDirectory: String, reportDirectory: String): String
    external fun nativeSummarizeDirectoryComparison(rawJson: String): String

    external fun nativeSearchDirectory(resultDirectory: String, query: String): String
    external fun nativeSummarizeDirectorySearch(rawJson: String, query: String): String

    external fun nativeListFiles(resultDirectory: String, extension: String): String

    external fun nativeCompareDecompilerOutputs(resultDirectory: String): String
    external fun nativeSummarizeDecompilerComparison(rawJson: String): String

    external fun nativeCreateDirectoryZip(sourceDirectory: String, outputZip: String): String

    external fun nativeCreateClassIndexJar(sourceDirectory: String, outputJar: String): String
    external fun nativeValidateClassIndexResult(rawJson: String): String

    external fun nativeWriteDecompilerJava(resultDirectory: String, engine: String, className: String, source: String): String

    external fun nativeCopyDecompilerFallback(resultDirectory: String, relativePath: String): String

    external fun nativeCreateRecoveredProject(resultDirectory: String): String

    external fun nativeSummarizeRecoveredProject(rawJson: String): String

    external fun nativeSentinelClassBytes(): ByteArray

    external fun nativeClassName(classBytes: ByteArray): String

    external fun nativeReadClassBytes(classPath: String): ByteArray?
}
