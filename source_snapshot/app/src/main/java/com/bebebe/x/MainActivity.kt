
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
import java.util.Collections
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

        page.addView(label("BEBEBE X 3.4", 30f, purple, true))
        page.addView(label("Java Decompiler • Dependency Analyzer", 14f, Color.WHITE))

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

                val base = File(filesDir, "bebebe_output")

                if (base.exists()) {
                    check(base.deleteRecursively()) {
                        "Не удалось очистить папку результатов"
                    }
                }

                check(base.mkdirs() || base.isDirectory) {
                    "Не удалось создать папку результатов"
                }

                val javaDir = File(base, "decompiled")

                check(javaDir.mkdirs() || javaDir.isDirectory) {
                    "Не удалось создать папку decompiled"
                }

                var count = 0
                var classCount = 0
                var bytes = 0L

                contentResolver.openInputStream(uri).use { raw ->
                    requireNotNull(raw) {
                        "Не удалось открыть файл"
                    }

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
                                ) && out.canonicalPath != base.canonicalPath
                            ) {
                                zip.closeEntry()
                                continue
                            }

                            if (entry.isDirectory) {
                                check(out.mkdirs() || out.isDirectory) {
                                    "Не удалось создать папку: ${entry.name}"
                                }
                            } else {
                                check(out.parentFile?.let {
                                    it.mkdirs() || it.isDirectory
                                } ?: false) {
                                    "Не удалось создать папку для ${entry.name}"
                                }

                                FileOutputStream(out).use { stream ->
                                    val buffer = ByteArray(8192)

                                    while (true) {
                                        val n = zip.read(buffer)
                                        if (n <= 0) break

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

                // Ищем JAR-зависимости внутри распакованного архива.
                val jarFiles = base.walkTopDown()
                    .filter {
                        it.isFile &&
                        it.extension.equals("jar", true) &&
                        !it.absolutePath.startsWith(
                            javaDir.absolutePath + File.separator
                        )
                    }
                    .toList()

                // Корневая папка содержит отдельно распакованные CLASS.
                // JAR-файлы добавляются как дополнительные зависимости.
                val classPathEntries = mutableListOf<String>()
                classPathEntries.add(base.absolutePath)

                jarFiles.forEach { jar ->
                    classPathEntries.add(jar.absolutePath)
                }

                val extraClassPath = classPathEntries
                    .distinct()
                    .joinToString(File.pathSeparator)

                val classFiles = base.walkTopDown()
                    .filter {
                        it.isFile &&
                        it.extension.equals("class", true) &&
                        !it.absolutePath.startsWith(
                            javaDir.absolutePath + File.separator
                        )
                    }
                    .toList()

                val errors = Collections.synchronizedList(
                    mutableListOf<String>()
                )

                val javaFiles = Collections.synchronizedSet(
                    linkedSetOf<String>()
                )

                if (classFiles.isNotEmpty()) {

                    val sinkFactory = object : OutputSinkFactory {

                        override fun getSupportedSinks(
                            sinkType: OutputSinkFactory.SinkType,
                            available: Collection<OutputSinkFactory.SinkClass>
                        ): List<OutputSinkFactory.SinkClass> {

                            return if (
                                sinkType == OutputSinkFactory.SinkType.JAVA &&
                                available.contains(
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

                        override fun <T> getSink(
                            sinkType: OutputSinkFactory.SinkType,
                            sinkClass: OutputSinkFactory.SinkClass
                        ): OutputSinkFactory.Sink<T> {

                            if (
                                sinkType == OutputSinkFactory.SinkType.JAVA &&
                                sinkClass == OutputSinkFactory.SinkClass.DECOMPILED
                            ) {
                                val sink =
                                    OutputSinkFactory.Sink<SinkReturns.Decompiled> { item ->

                                        try {
                                            val packagePath =
                                                item.getPackageName()
                                                    .replace('.', '/')
                                                    .trim('/')

                                            val className =
                                                item.getClassName()
                                                    .substringAfterLast('.')

                                            require(
                                                className.isNotBlank() &&
                                                !className.contains('/') &&
                                                className != "." &&
                                                className != ".."
                                            ) {
                                                "Некорректное имя класса"
                                            }

                                            val relative =
                                                if (packagePath.isBlank()) {
                                                    "$className.java"
                                                } else {
                                                    "$packagePath/$className.java"
                                                }

                                            val outputFile =
                                                File(javaDir, relative)

                                            check(
                                                outputFile.canonicalPath.startsWith(
                                                    javaDir.canonicalPath +
                                                        File.separator
                                                )
                                            ) {
                                                "Недопустимый путь Java-файла"
                                            }

                                            check(
                                                outputFile.parentFile?.let {
                                                    it.mkdirs() || it.isDirectory
                                                } ?: false
                                            ) {
                                                "Не удалось создать папку Java"
                                            }

                                            val code = item.getJava()

                                            require(code.isNotBlank()) {
                                                "Пустой Java-код"
                                            }

                                            outputFile.writeText(code)

                                            synchronized(javaFiles) {
                                                javaFiles.add(relative)
                                            }

                                        } catch (e: Exception) {
                                            errors.add(
                                                "Ошибка сохранения Java: ${e.message}"
                                            )
                                        }
                                    }

                                @Suppress("UNCHECKED_CAST")
                                return sink as OutputSinkFactory.Sink<T>
                            }

                            return OutputSinkFactory.Sink { value ->
                                if (
                                    sinkType == OutputSinkFactory.SinkType.EXCEPTION
                                ) {
                                    errors.add(
                                        value?.toString()
                                            ?: "CFR вернул пустую ошибку"
                                    )
                                }
                            }
                        }
                    }

                    try {
                        val options = mapOf(
                            "extraclasspath" to extraClassPath,
                            "silent" to "true"
                        )

                        CfrDriver.Builder()
                            .withOptions(options)
                            .withOutputSink(sinkFactory)
                            .build()
                            .analyse(classFiles.map {
                                it.absolutePath
                            })

                    } catch (e: Exception) {
                        errors.add(
                            "Ошибка запуска CFR: ${e.message}"
                        )
                    }
                }

                val decompiled = synchronized(javaFiles) {
                    javaFiles.size
                }

                val errorSnapshot = synchronized(errors) {
                    errors.toList()
                }

                val report = buildString {
                    appendLine("BEBEBE X 3.4")
                    appendLine("Файл: $name")
                    appendLine("Извлечено файлов: $count")
                    appendLine("Найдено CLASS: $classCount")
                    appendLine("Найдено JAR-зависимостей: ${jarFiles.size}")
                    appendLine("Декомпилировано: $decompiled")
                    appendLine("Java-файлов сохранено: $decompiled")
                    appendLine("Ошибок: ${errorSnapshot.size}")
                    appendLine("Размер: $bytes байт")
                    appendLine()
                    appendLine("Список найденных JAR:")
                    jarFiles.forEach {
                        appendLine(it.relativeTo(base).invariantSeparatorsPath)
                    }
                    appendLine()
                    appendLine("Исходники находятся в decompiled/")
                    appendLine()
                    errorSnapshot.take(300).forEach {
                        appendLine(it)
                    }
                }

                File(base, "BEBEBE_ANALYSIS.txt").writeText(report)

                val savedFiles = base.walkTopDown()
                    .filter { it.isFile }
                    .toList()

                check(savedFiles.isNotEmpty()) {
                    "Папка результатов пуста"
                }

                resultDir = base

                runOnUiThread {
                    status.text =
                        "Готово: $count файлов, $decompiled Java, ${jarFiles.size} JAR"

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

    private fun safePath(raw: String): String? {
        val normalized = raw.replace('\\', '/')

        if (normalized.startsWith("/")) return null
        if (normalized.contains('\u0000')) return null
        if (normalized.split('/').any { it == ".." }) return null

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
        if (resultDir?.isDirectory != true) {
            status.text = "Нет папки с результатами. Сначала обработай архив."
            return
        }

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
        val dir = resultDir

        if (dir == null || !dir.isDirectory) {
            status.text = "Папка результатов не найдена"
            return
        }

        status.text = "Подготовка ZIP…"

        Thread {
            try {
                val files = dir.walkTopDown()
                    .filter { it.isFile }
                    .toList()

                require(files.isNotEmpty()) {
                    "Папка результатов пуста: ${dir.absolutePath}"
                }

                var entriesWritten = 0
                var totalBytes = 0L

                val raw = contentResolver.openOutputStream(uri, "wt")
                    ?: error("Не удалось открыть файл для записи")

                ZipOutputStream(BufferedOutputStream(raw)).use { zip ->

                    files.forEach { file ->
                        val relative = file.relativeTo(dir)
                            .invariantSeparatorsPath

                        zip.putNextEntry(ZipEntry(relative))

                        file.inputStream().use { input ->
                            val buffer = ByteArray(8192)

                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break

                                zip.write(buffer, 0, n)
                                totalBytes += n
                            }
                        }

                        zip.closeEntry()
                        entriesWritten++
                    }
                }

                check(entriesWritten > 0) {
                    "В ZIP не добавлено ни одного файла"
                }

                runOnUiThread {
                    status.text =
                        "ZIP готов: $entriesWritten файлов, $totalBytes байт"
                }

            } catch (e: Exception) {
                runOnUiThread {
                    status.text =
                        "Ошибка экспорта: ${e.message}"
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

    
