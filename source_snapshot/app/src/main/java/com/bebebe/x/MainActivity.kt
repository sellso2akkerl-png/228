
package com.bebebe.x

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.net.Uri
import android.view.ViewGroup
import android.widget.*
import android.graphics.Color
import android.provider.OpenableColumns
import java.io.*
import java.util.zip.*
import org.benf.cfr.reader.api.CfrDriver
import org.benf.cfr.reader.api.OutputSinkFactory
import org.benf.cfr.reader.api.SinkReturns

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var log: TextView
    private lateinit var exportButton: Button

    @Volatile
    private var resultDir: File? = null

    private var sourceName = "archive"

    private val purple = Color.rgb(177, 105, 255)
    private val dark = Color.rgb(13, 12, 24)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = dark
        window.navigationBarColor = dark

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 28, 24, 24)
            setBackgroundColor(dark)
        }

        page.addView(label("BEBEBE X 3.1", 30f, purple, true))
        page.addView(label("Java Decompiler • Archive Analyzer", 14f, Color.WHITE))

        val pick = Button(this).apply {
            text = "Выбрать JAR / APK / ZIP"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                startActivityForResult(intent, PICK_FILE)
            }
        }
        page.addView(pick, matchWrap())

        exportButton = Button(this).apply {
            text = "Экспортировать результаты ZIP"
            isEnabled = false
            setOnClickListener { createExport() }
        }
        page.addView(exportButton, matchWrap())

        status = label("Ожидание файла…", 16f, purple, true)
        page.addView(status)

        page.addView(label("Журнал и результат", 18f, Color.WHITE, true))

        log = label("Готово к работе.", 12f, Color.LTGRAY)
        val scroll = ScrollView(this).apply {
            addView(log)
            setBackgroundColor(Color.rgb(25, 23, 40))
        }

        page.addView(
            scroll,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        )

        setContentView(page)
    }

    private fun label(
        value: String,
        size: Float,
        color: Int,
        bold: Boolean = false
    ): TextView {
        return TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(null, android.graphics.Typeface.BOLD)
            setPadding(0, 8, 0, 8)
        }
    }

    private fun matchWrap() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = 10
    }

    @Deprecated("Deprecated API")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)

        if (resultCode != RESULT_OK) return

        val uri = data?.data ?: return

        when (requestCode) {
            PICK_FILE -> processArchive(uri)
            CREATE_ZIP -> writeExport(uri)
        }
    }

    private fun processArchive(uri: Uri) {
        status.text = "Обработка архива…"
        exportButton.isEnabled = false
        resultDir = null

        Thread {
            try {
                val name = queryName(uri) ?: "input.jar"
                sourceName = name.substringBeforeLast('.', name)

                val base = File(cacheDir, "bebebe_output")
                base.deleteRecursively()
                check(base.mkdirs()) { "Не удалось создать папку" }

                val javaDir = File(base, "decompiled")
                check(javaDir.mkdirs()) { "Не удалось создать decompiled" }

                var count = 0
                var classCount = 0
                var bytes = 0L

                contentResolver.openInputStream(uri).use { raw ->
                    requireNotNull(raw) { "Не удалось открыть файл" }

                    ZipInputStream(BufferedInputStream(raw)).use { zip ->
                        while (true) {
                            val entry = zip.nextEntry ?: break
                            val safe = safePath(entry.name)

                            if (safe == null) {
                                zip.closeEntry()
                                continue
                            }

                            val out = File(base, safe)

                            if (!out.canonicalPath.startsWith(
                                    base.canonicalPath + File.separator
                                )) {
                                zip.closeEntry()
                                continue
                            }

                            if (entry.isDirectory) {
                                out.mkdirs()
                            } else {
                                out.parentFile?.mkdirs()

                                FileOutputStream(out).use { stream ->
                                    val buffer = ByteArray(8192)

                                    while (true) {
                                        val n = zip.read(buffer)
                                        if (n < 0) break

                                        bytes += n
                                        require(bytes <= MAX_BYTES) {
                                            "Превышен лимит 512 МБ"
                                        }

                                        stream.write(buffer, 0, n)
                                    }
                                }

                                count++

                                if (safe.endsWith(".class", true)) {
                                    classCount++
                                }
                            }

                            zip.closeEntry()
                        }
                    }
                }

                require(count > 0) {
                    "Архив пуст или повреждён"
                }

                val classFiles = base.walkTopDown()
                    .filter {
                        it.isFile &&
                        it.extension.equals("class", true) &&
                        !it.absolutePath.startsWith(javaDir.absolutePath)
                    }
                    .toList()

                val errors = mutableListOf<String>()
                var decompiled = 0

                // Группируем классы по пакетам.
                // CFR получает все классы одного пакета вместе.
                val groups = classFiles.groupBy {
                    it.parentFile?.absolutePath ?: ""
                }

                for ((_, group) in groups) {
                    try {
                        val javaCodeByName = decompile(group)

                        for (classFile in group) {
                            val className = classFile.nameWithoutExtension
                            val javaCode = javaCodeByName[className]

                            if (javaCode.isNullOrBlank()) {
                                errors.add(
                                    "${classFile.name}: CFR не вернул Java-код"
                                )
                                continue
                            }

                            val relative = classFile.relativeTo(base)
                                .invariantSeparatorsPath

                            val outputFile = File(
                                javaDir,
                                relative.removeSuffix(".class") + ".java"
                            )

                            outputFile.parentFile?.mkdirs()
                            outputFile.writeText(javaCode)

                            if (outputFile.length() > 0) {
                                decompiled++
                            } else {
                                errors.add(
                                    "${classFile.name}: пустой файл"
                                )
                            }
                        }

                    } catch (e: Exception) {
                        group.forEach {
                            errors.add(
                                "${it.name}: ${e.message ?: "ошибка CFR"}"
                            )
                        }
                    }
                }

                val report = buildString {
                    appendLine("BEBEBE X 3.1")
                    appendLine("Файл: $name")
                    appendLine("Извлечено файлов: $count")
                    appendLine("Найдено CLASS: $classCount")
                    appendLine("Декомпилировано: $decompiled")
                    appendLine("Ошибок: ${errors.size}")
                    appendLine("Размер: $bytes байт")
                    appendLine()
                    appendLine("Исходники находятся в decompiled/")
                    appendLine()
                    errors.take(500).forEach {
                        appendLine(it)
                    }
                }

                File(base, "BEBEBE_ANALYSIS.txt").writeText(report)

                resultDir = base

                runOnUiThread {
                    status.text =
                        "Готово: $count файлов, $decompiled Java-классов"
                    log.text = report
                    exportButton.isEnabled = true
                }

            } catch (e: Exception) {
                runOnUiThread {
                    status.text = "Ошибка обработки"
                    log.text = e.stackTraceToString().take(10000)
                }
            }
        }.start()
    }

    private fun decompile(
        classFiles: List<File>
    ): Map<String, String> {

        val results = linkedMapOf<String, String>()
        val exceptionMessages = mutableListOf<String>()

        val sinkFactory = object : OutputSinkFactory {

            override fun getSupportedSinks(
                sinkType: OutputSinkFactory.SinkType,
                available: Collection<OutputSinkFactory.SinkClass>
            ): List<OutputSinkFactory.SinkClass> {

                return when (sinkType) {
                    OutputSinkFactory.SinkType.JAVA -> {
                        if (available.contains(
                                OutputSinkFactory.SinkClass.DECOMPILED
                            )
                        ) {
                            listOf(
                                OutputSinkFactory.SinkClass.DECOMPILED,
                                OutputSinkFactory.SinkClass.STRING
                            )
                        } else {
                            listOf(OutputSinkFactory.SinkClass.STRING)
                        }
                    }

                    OutputSinkFactory.SinkType.EXCEPTION -> {
                        if (available.contains(
                                OutputSinkFactory.SinkClass.EXCEPTION_MESSAGE
                            )
                        ) {
                            listOf(
                                OutputSinkFactory.SinkClass.EXCEPTION_MESSAGE,
                                OutputSinkFactory.SinkClass.STRING
                            )
                        } else {
                            listOf(OutputSinkFactory.SinkClass.STRING)
                        }
                    }

                    else -> listOf(OutputSinkFactory.SinkClass.STRING)
                }
            }

            override fun <T> getSink(
                sinkType: OutputSinkFactory.SinkType,
                sinkClass: OutputSinkFactory.SinkClass
            ): OutputSinkFactory.Sink<T> {

                return when {
                    sinkType == OutputSinkFactory.SinkType.JAVA &&
                    sinkClass == OutputSinkFactory.SinkClass.DECOMPILED -> {
                        OutputSinkFactory.Sink { value ->
                            val item = value as SinkReturns.Decompiled
                            val key = item.getClassName()
                            val java = item.getJava()

                            results[key] = java
                        }
                    }

                    sinkType == OutputSinkFactory.SinkType.JAVA &&
                    sinkClass == OutputSinkFactory.SinkClass.STRING -> {
                        OutputSinkFactory.Sink { value ->
                            val text = value.toString()
                            val key = classFiles.firstOrNull {
                                it.nameWithoutExtension !in results
                            }?.nameWithoutExtension

                            if (key != null && text.isNotBlank()) {
                                results[key] = text
                            }
                        }
                    }

                    sinkType == OutputSinkFactory.SinkType.EXCEPTION -> {
                        OutputSinkFactory.Sink { value ->
                            exceptionMessages.add(value.toString())
                        }
                    }

                    else -> {
                        OutputSinkFactory.Sink { }
                    }
                }
            }
        }

        val driver = CfrDriver.Builder()
            .withOutputSink(sinkFactory)
            .build()

        driver.analyse(classFiles.map { it.absolutePath })

        if (results.isEmpty() && exceptionMessages.isNotEmpty()) {
            throw IllegalStateException(
                exceptionMessages.take(5).joinToString("\n")
            )
        }

        return results
    }

    private fun safePath(raw: String): String? {
        val normalized = raw.replace('\\', '/')

        if (normalized.startsWith("/")) return null
        if (normalized.contains('\u0000')) return null
        if (normalized.split('/').any { it == ".." }) return null
        if (normalized.isBlank()) return null

        return normalized
    }

    private fun queryName(uri: Uri): String? {
        contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                return cursor.getString(0)
            }
        }

        return uri.lastPathSegment
    }

    private fun createExport() {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/zip"
            putExtra(
                Intent.EXTRA_TITLE,
                "${sourceName}_decompiled.zip"
            )
        }

        startActivityForResult(intent, CREATE_ZIP)
    }

    private fun writeExport(uri: Uri) {
        val dir = resultDir ?: return

        status.text = "Создание ZIP…"

        Thread {
            try {
                contentResolver.openOutputStream(uri).use { raw ->
                    requireNotNull(raw) {
                        "Не удалось создать файл"
                    }

                    ZipOutputStream(BufferedOutputStream(raw)).use { zip ->
                        dir.walkTopDown()
                            .filter { it.isFile }
                            .forEach { file ->

                                val relative =
                                    file.relativeTo(dir).invariantSeparatorsPath

                                zip.putNextEntry(ZipEntry(relative))

                                file.inputStream().use {
                                    it.copyTo(zip)
                                }

                                zip.closeEntry()
                            }
                    }
                }

                runOnUiThread {
                    status.text = "ZIP успешно сохранён"
                }

            } catch (e: Exception) {
                runOnUiThread {
                    status.text = "Ошибка экспорта: ${e.message}"
                }
            }
        }.start()
    }

    companion object {
        private const val PICK_FILE = 1001
        private const val CREATE_ZIP = 1002
        private const val MAX_BYTES = 512L * 1024L * 1024L
    }
}
