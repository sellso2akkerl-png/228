package com.bebebe.x

import android.app.AlertDialog
import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.net.Uri
import android.graphics.Color
import android.view.ViewGroup
import android.widget.*
import android.provider.OpenableColumns
import java.io.*
import java.security.MessageDigest
import java.util.Collections
import java.util.zip.*
import org.benf.cfr.reader.api.CfrDriver
import org.benf.cfr.reader.api.OutputSinkFactory
import org.benf.cfr.reader.api.SinkReturns
import org.jetbrains.java.decompiler.api.Decompiler
import org.jetbrains.java.decompiler.main.decompiler.DirectoryResultSaver

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var log: TextView
    private lateinit var searchInput: EditText
    private lateinit var exportButton: Button

    private var resultDir: File? = null
    private var firstCompareDir: File? = null
    private var secondCompareDir: File? = null
    private var sourceName = "archive"

    private val purple = Color.rgb(177, 105, 255)
    private val dark = Color.rgb(13, 12, 24)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = dark
        window.navigationBarColor = dark

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 20, 20, 20)
            setBackgroundColor(dark)
        }

        page.addView(label("BEBEBE X 4.0", 29f, purple, true))
        page.addView(label("ULTIMATE ANALYZER", 14f, Color.WHITE))

        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        scroll.addView(content)

        addButton(content, "Выбрать APK / JAR / ZIP") {
            pickArchive(PICK_FILE)
        }

        addButton(content, "Просмотр файлов") {
            showFiles()
        }

        addButton(content, "Просмотр Java-кода") {
            showJavaFiles()
        }

        addButton(content, "Умный поиск") {
            searchFiles()
        }

        addButton(content, "Анализ зависимостей") {
            analyzeDependencies()
        }

        addButton(content, "Расширенная статистика") {
            showStatistics()
        }

        addButton(content, "Сравнить два архива") {
            pickArchive(PICK_FIRST)
        }

        exportButton = Button(this).apply {
            text = "Экспортировать ZIP"
            isEnabled = false
            setOnClickListener { createExport() }
        }
        content.addView(exportButton, matchWrap())

        status = label("Ожидание файла…", 16f, purple, true)
        content.addView(status)

        searchInput = EditText(this).apply {
            hint = "Введите текст для поиска"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.LTGRAY)
        }
        content.addView(searchInput)

        content.addView(
            label("Результаты", 18f, Color.WHITE, true)
        )

        log = label("BEBEBE X 4.0 готов.", 12f, Color.LTGRAY)
        content.addView(log)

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
            if (bold) {
                setTypeface(null, android.graphics.Typeface.BOLD)
            }
            setPadding(0, 9, 0, 9)
        }
    }

    private fun matchWrap() =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = 7
        }

    private fun addButton(
        parent: LinearLayout,
        title: String,
        action: () -> Unit
    ) {
        val button = Button(this).apply {
            text = title
            setOnClickListener { action() }
        }
        parent.addView(button, matchWrap())
    }

    private fun showResult(text: String) {
        runOnUiThread {
            log.text = text
        }
    }

    private fun setStatus(text: String) {
        runOnUiThread {
            status.text = text
        }
    }

    private fun pickArchive(request: Int) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, request)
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
            PICK_FIRST -> {
                processCompareFirst(uri)
            }
            PICK_SECOND -> {
                processCompareSecond(uri)
            }
            CREATE_ZIP -> writeExport(uri)
        }
    }

    private fun queryName(uri: Uri): String {
        contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null
        )?.use {
            if (it.moveToFirst()) {
                return it.getString(0) ?: "archive"
            }
        }
        return uri.lastPathSegment ?: "archive"
    }

    private fun safePath(raw: String): String? {
        val path = raw.replace('\\', '/')
        if (path.startsWith("/")) return null
        if (path.contains('\u0000')) return null
        if (path.split('/').any { it == ".." }) return null
        return path
    }

    private fun extractArchive(
        uri: Uri,
        destination: File
    ): Int {
        if (destination.exists()) {
            check(destination.deleteRecursively()) {
                "Не удалось очистить папку"
            }
        }

        check(destination.mkdirs() || destination.isDirectory)

        var count = 0
        var totalBytes = 0L

        val raw = contentResolver.openInputStream(uri)
            ?: error("Не удалось открыть архив")

        ZipInputStream(BufferedInputStream(raw)).use { zip ->

            while (true) {
                val entry = zip.nextEntry ?: break
                val safe = safePath(entry.name)

                if (safe == null) {
                    zip.closeEntry()
                    continue
                }

                val output = File(destination, safe)

                check(
                    output.canonicalPath.startsWith(
                        destination.canonicalPath + File.separator
                    )
                ) {
                    "Недопустимый путь в архиве"
                }

                if (entry.isDirectory) {
                    check(output.mkdirs() || output.isDirectory)
                } else {
                    check(output.parentFile?.let {
                        it.mkdirs() || it.isDirectory
                    } ?: false)

                    FileOutputStream(output).use { stream ->
                        val buffer = ByteArray(8192)

                        while (true) {
                            val n = zip.read(buffer)
                            if (n < 0) break

                            totalBytes += n
                            require(totalBytes <= MAX_BYTES) {
                                "Превышен лимит 512 МБ"
                            }

                            stream.write(buffer, 0, n)
                        }
                    }

                    count++
                }

                zip.closeEntry()
            }
        }

        return count
    }

    private fun processArchive(uri: Uri) {
        Thread {
            try {
                sourceName = queryName(uri)
                setStatus("Распаковка архива…")

                val destination = File(filesDir, "bebebe_output")
                val extracted = extractArchive(uri, destination)
                resultDir = destination

                val classFiles = destination.walkTopDown()
                    .filter { it.isFile && it.extension.equals("class", true) }
                    .toList()

                val jarFiles = destination.walkTopDown()
                    .filter { it.isFile && it.extension.equals("jar", true) }
                    .toList()

                val javaDir = File(destination, "decompiled")
                javaDir.mkdirs()

                setStatus("Декомпиляция ${classFiles.size} CLASS…")

                var decompiled = 0
                var errors = 0

                if (classFiles.isNotEmpty()) {
                    val options = mapOf(
                        "silent" to "true",
                        "extraclasspath" to (
                            destination.absolutePath +
                            File.pathSeparator +
                            jarFiles.joinToString(File.pathSeparator) {
                                it.absolutePath
                            }
                        )
                    )

                    val sinkFactory = object : OutputSinkFactory {

                        override fun getSupportedSinks(
                            sinkType: OutputSinkFactory.SinkType,
                            available: Collection<OutputSinkFactory.SinkClass>
                        ): List<OutputSinkFactory.SinkClass> {
                            return when (sinkType) {
                                OutputSinkFactory.SinkType.JAVA ->
                                    listOf(OutputSinkFactory.SinkClass.DECOMPILED)
                                else -> available.toList()
                            }
                        }

                        override fun <T> getSink(
                            sinkType: OutputSinkFactory.SinkType,
                            sinkClass: OutputSinkFactory.SinkClass
                        ): OutputSinkFactory.Sink<T> {
                            return object : OutputSinkFactory.Sink<T> {
                                override fun write(value: T) {
                                    if (
                                        sinkType == OutputSinkFactory.SinkType.JAVA &&
                                        sinkClass == OutputSinkFactory.SinkClass.DECOMPILED
                                    ) {
                                        try {
                                            val item = value as SinkReturns.Decompiled
                                            val javaCode = item.getJava()

                                            if (!javaCode.isNullOrBlank()) {
                                                val className = item.getClassName()
                                                    ?: "Unknown_${System.nanoTime()}"

                                                // Берём package непосредственно из Java-кода CFR.
                                                val packageName = Regex(
                                                    """(?m)^\s*package\s+([A-Za-z0-9_$.]+)\s*;"""
                                                ).find(javaCode)?.groupValues?.get(1)

                                                val simpleName = className
                                                    .replace('\\', '/')
                                                    .substringAfterLast('/')
                                                    .substringAfterLast('.')
                                                    .removeSuffix(".java")
                                                    .replace(Regex("[^A-Za-z0-9_$]"), "_")
                                                    .ifBlank { "Unknown_${System.nanoTime()}" }

                                                val packagePath = packageName
                                                    ?.split('.')
                                                    ?.filter { it.isNotBlank() }
                                                    ?.joinToString("/") { part ->
                                                        part.replace(
                                                            Regex("[^A-Za-z0-9_$]"),
                                                            "_"
                                                        )
                                                    }
                                                    ?: className
                                                        .replace('\\', '/')
                                                        .substringBeforeLast('/', "")
                                                        .replace('.', '/')
                                                        .trim('/')

                                                val relativeJavaPath = listOf(
                                                    packagePath,
                                                    "$simpleName.java"
                                                )
                                                    .filter { it.isNotBlank() }
                                                    .joinToString("/")

                                                val output = File(javaDir, relativeJavaPath)

                                                check(
                                                    output.canonicalPath.startsWith(
                                                        javaDir.canonicalPath + File.separator
                                                    )
                                                ) {
                                                    "Недопустимый путь Java-класса"
                                                }

                                                output.parentFile?.mkdirs()
                                                output.writeText(javaCode)

                                                synchronized(this@MainActivity) {
                                                    decompiled++
                                                }
                                            } else {
                                                synchronized(this@MainActivity) {
                                                    errors++
                                                }
                                            }
                                        } catch (_: Exception) {
                                            synchronized(this@MainActivity) {
                                                errors++
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    try {
                        val driver = CfrDriver.Builder()
                            .withOptions(options)
                            .withOutputSink(sinkFactory)
                            .build()

                        driver.analyse(
                            classFiles.map { it.absolutePath }
                        )
                    } catch (e: Exception) {
                        errors++
                        showResult("Ошибка CFR: ${e.message}")
                    }
                }

                // Второй движок: Vineflower. Результаты хранятся отдельно от CFR.
                var vineflowerErrors = 0
                var vineflowerErrorMessage = ""

                val vineflowerDir = File(destination, "decompiled_vineflower")

                if (vineflowerDir.exists()) {
                    vineflowerDir.deleteRecursively()
                }

                if (classFiles.isNotEmpty()) {
                    try {
                        setStatus("Vineflower: обработка ${classFiles.size} CLASS…")

                        check(
                            vineflowerDir.mkdirs() || vineflowerDir.isDirectory
                        ) {
                            "Не удалось создать папку Vineflower"
                        }

                        val builder = Decompiler.builder()
                            .inputs(*classFiles.toTypedArray())
                            .output(DirectoryResultSaver(vineflowerDir))
                            .option("include-runtime", false)

                        if (jarFiles.isNotEmpty()) {
                            builder.libraries(*jarFiles.toTypedArray())
                        }

                        builder.build().decompile()
                    } catch (e: Throwable) {
                        vineflowerErrors++
                        vineflowerErrorMessage = e.stackTraceToString()
                    }
                }

                val vineflowerCount = if (vineflowerDir.exists()) {
                    vineflowerDir.walkTopDown().count {
                        it.isFile && it.extension.equals("java", true)
                    }
                } else {
                    0
                }

                val javaCount = javaDir.walkTopDown()
                    .count { it.isFile && it.extension.equals("java", true) }

                runOnUiThread {
                    exportButton.isEnabled = true
                }

                setStatus("Обработка завершена")
                showResult(
                    """
                    BEBEBE X 4.0

                    Исходный файл: $sourceName

                    Извлечено файлов: $extracted
                    Найдено CLASS: ${classFiles.size}
                    Найдено JAR: ${jarFiles.size}
                    Декомпилировано Java: $javaCount
                    Ошибок CFR: $errors

                    Java от Vineflower: $vineflowerCount
                    Ошибок Vineflower: $vineflowerErrors

                    ${if (vineflowerErrorMessage.isNotBlank()) "ОШИБКА VINEFLOWER:\\n$vineflowerErrorMessage" else ""}
                    """.trimIndent()
                )

            } catch (e: Exception) {
                setStatus("Ошибка обработки")
                showResult("Ошибка: ${e.message}")
            }
        }.start()
    }

    private fun allFiles(): List<File> {
        val root = resultDir ?: return emptyList()
        if (!root.exists()) return emptyList()

        return root.walkTopDown()
            .filter { it.isFile }
            .toList()
    }

    private fun showFiles() {
        val files = allFiles()

        if (files.isEmpty()) {
            showResult("Сначала выбери и обработай архив.")
            return
        }

        val text = files.take(300).joinToString("\n") {
            val root = resultDir!!
            it.relativeTo(root).path
        }

        showResult(
            "Файлов: ${files.size}\n\n$text" +
            if (files.size > 300) "\n\nПоказаны первые 300 файлов." else ""
        )
    }

    private fun showJavaFiles() {
        val root = resultDir
        if (root == null) {
            showResult("Сначала обработай архив.")
            return
        }

        val javaFiles = root.walkTopDown()
            .filter { it.isFile && it.extension.equals("java", true) }
            .toList()

        if (javaFiles.isEmpty()) {
            showResult("Java-файлы пока не найдены.")
            return
        }

        val names = javaFiles.take(200).map {
            it.relativeTo(root).path
        }

        AlertDialog.Builder(this)
            .setTitle("Java-файлы: ${javaFiles.size}")
            .setItems(names.toTypedArray()) { _, which ->
                showJavaCode(javaFiles[which])
            }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun showJavaCode(file: File) {
        try {
            val code = file.readText()

            val view = TextView(this).apply {
                text = code
                textSize = 12f
                setTextColor(Color.WHITE)
                setBackgroundColor(Color.rgb(20, 20, 30))
                setPadding(16, 16, 16, 16)
                typeface = android.graphics.Typeface.MONOSPACE
            }

            val scroll = ScrollView(this)
            scroll.addView(view)

            AlertDialog.Builder(this)
                .setTitle(file.name)
                .setView(scroll)
                .setPositiveButton("Закрыть", null)
                .show()

        } catch (e: Exception) {
            showResult("Не удалось открыть файл: ${e.message}")
        }
    }

    private fun searchFiles() {
        val query = searchInput.text.toString().trim()

        if (query.isEmpty()) {
            showResult("Введи текст для поиска.")
            return
        }

        Thread {
            val matches = mutableListOf<String>()

            allFiles().forEach { file ->
                if (matches.size >= 200) return@forEach

                try {
                    if (file.length() <= 2_000_000L) {
                        val content = file.readText(
                            Charsets.UTF_8
                        )

                        if (content.contains(query, ignoreCase = true)) {
                            matches.add(
                                file.relativeTo(resultDir!!).path
                            )
                        }
                    }
                } catch (_: Exception) {
                }
            }

            showResult(
                "Поиск: $query\nНайдено: ${matches.size}\n\n" +
                if (matches.isEmpty()) "Совпадений нет."
                else matches.joinToString("\n")
            )
        }.start()
    }

    private fun showStatistics() {
        val files = allFiles()

        if (files.isEmpty()) {
            showResult("Сначала обработай архив.")
            return
        }

        val classes = files.count { it.extension.equals("class", true) }
        val javaFiles = files.filter { it.extension.equals("java", true) }
        val jars = files.filter { it.extension.equals("jar", true) }
        val xml = files.count { it.extension.equals("xml", true) }
        val json = files.count { it.extension.equals("json", true) }

        val resourceExtensions = setOf(
            "png", "jpg", "jpeg", "webp", "gif", "bmp",
            "webm", "mp3", "ogg", "wav", "ttf", "otf",
            "properties", "txt", "html", "css", "smali",
            "dex", "so", "arsc"
        )
        val resources = files.count {
            it.extension.lowercase() in resourceExtensions
        }

        val packageRegex = Regex(
            """(?m)^\s*package\s+([A-Za-z0-9_$.]+)\s*;"""
        )
        val methodRegex = Regex(
            """(?m)^\s*(?:(?:public|protected|private|static|final|abstract|synchronized|native|default|strictfp)\s+)*(?:<[^>\n]+>\s*)?[\w.$\[\]<>?, ]+\s+\w+\s*\([^;\n]*\)\s*(?:throws\s+[\w., ]+)?\s*\{"""
        )
        val fieldRegex = Regex(
            """(?m)^\s*(?:(?:public|protected|private|static|final|transient|volatile)\s+)+[\w.$\[\]<>?, ]+\s+\w+\s*(?:=|;)"""
        )

        var methodCount = 0
        var fieldCount = 0
        val packages = sortedSetOf<String>()

        javaFiles.forEach { file ->
            try {
                if (file.length() <= 5_000_000L) {
                    val code = file.readText(Charsets.UTF_8)
                    methodCount += methodRegex.findAll(code).count()
                    fieldCount += fieldRegex.findAll(code).count()
                    packageRegex.find(code)?.groupValues?.getOrNull(1)?.let {
                        packages.add(it)
                    }
                }
            } catch (_: Exception) {
            }
        }

        val totalBytes = files.sumOf { it.length() }
        val decompiled = javaFiles.size
        val failed = (classes - decompiled).coerceAtLeast(0)

        val report = buildString {
            appendLine("РАСШИРЕННАЯ СТАТИСТИКА BEBEBE X 4.0")
            appendLine()
            appendLine("Всего файлов: ${files.size}")
            appendLine("CLASS-файлов: $classes")
            appendLine("Java-файлов: $decompiled")
            appendLine("Успешно декомпилировано (по числу Java): $decompiled")
            appendLine("Без отдельного Java-файла: $failed")
            appendLine("JAR-библиотек: ${jars.size}")
            appendLine("Пакетов Java: ${packages.size}")
            appendLine("Методов (оценка по Java-коду): $methodCount")
            appendLine("Полей (оценка по Java-коду): $fieldCount")
            appendLine("XML: $xml")
            appendLine("JSON: $json")
            appendLine("Других ресурсов: $resources")
            appendLine()
            appendLine("Общий размер: ${totalBytes / 1024 / 1024} МБ")
            appendLine()
            appendLine("ПАКЕТЫ:")
            packages.take(200).forEach { appendLine(it) }
            if (packages.size > 200) {
                appendLine("... и ещё ${packages.size - 200}")
            }
            appendLine()
            appendLine("БИБЛИОТЕКИ:")
            jars.take(100).forEach {
                appendLine(it.relativeTo(resultDir!!).path)
            }
        }

        try {
            File(resultDir!!, "statistics_report.txt").writeText(report)
        } catch (_: Exception) {
        }

        showResult(report)
    }

    private fun analyzeDependencies() {
        val files = allFiles()

        val jars = files.filter {
            it.extension.equals("jar", true)
        }

        val classes = files.filter {
            it.extension.equals("class", true)
        }

        val packages = classes.mapNotNull {
            val parent = it.parentFile?.relativeTo(resultDir!!)?.path
            parent?.replace('/', '.')?.replace('\\', '.')
        }.distinct().sorted()

        val report = buildString {
            appendLine("АНАЛИЗ ЗАВИСИМОСТЕЙ")
            appendLine()
            appendLine("CLASS-файлов: ${classes.size}")
            appendLine("JAR-библиотек: ${jars.size}")
            appendLine()
            appendLine("НАЙДЕННЫЕ JAR:")
            jars.forEach {
                appendLine(it.relativeTo(resultDir!!).path)
            }
            appendLine()
            appendLine("ПАКЕТЫ:")
            packages.take(250).forEach {
                appendLine(it)
            }
        }

        showResult(report)

        try {
            File(resultDir, "dependency_report.txt")
                .writeText(report)
        } catch (_: Exception) {
        }
    }

    private fun processCompareFirst(uri: Uri) {
        Thread {
            try {
                val dir = File(cacheDir, "compare_first")
                extractArchive(uri, dir)
                firstCompareDir = dir

                runOnUiThread {
                    AlertDialog.Builder(this)
                        .setTitle("Первый архив сохранён")
                        .setMessage("Теперь выбери второй архив.")
                        .setPositiveButton("Выбрать") { _, _ ->
                            pickArchive(PICK_SECOND)
                        }
                        .setNegativeButton("Отмена", null)
                        .show()
                }
            } catch (e: Exception) {
                showResult("Ошибка первого архива: ${e.message}")
            }
        }.start()
    }

    private fun processCompareSecond(uri: Uri) {
        Thread {
            try {
                val dir = File(cacheDir, "compare_second")
                extractArchive(uri, dir)
                secondCompareDir = dir

                compareArchives()
            } catch (e: Exception) {
                showResult("Ошибка второго архива: ${e.message}")
            }
        }.start()
    }

    private fun compareArchives() {
        val first = firstCompareDir
        val second = secondCompareDir

        if (first == null || second == null) {
            showResult("Не удалось найти оба архива.")
            return
        }

        val firstFiles = first.walkTopDown()
            .filter { it.isFile }
            .associateBy { it.relativeTo(first).path }

        val secondFiles = second.walkTopDown()
            .filter { it.isFile }
            .associateBy { it.relativeTo(second).path }

        val added = secondFiles.keys - firstFiles.keys
        val removed = firstFiles.keys - secondFiles.keys
        val common = firstFiles.keys.intersect(secondFiles.keys)

        val changed = common.filter { path ->
            firstFiles[path]!!.length() != secondFiles[path]!!.length() ||
            !MessageDigest.isEqual(
                sha256(firstFiles[path]!!),
                sha256(secondFiles[path]!!)
            )
        }

        val report = buildString {
            appendLine("СРАВНЕНИЕ АРХИВОВ")
            appendLine()
            appendLine("Добавлено: ${added.size}")
            appendLine("Удалено: ${removed.size}")
            appendLine("Изменено: ${changed.size}")
            appendLine()
            appendLine("ДОБАВЛЕННЫЕ ФАЙЛЫ:")
            added.sorted().take(200).forEach { appendLine("+ $it") }
            appendLine()
            appendLine("УДАЛЁННЫЕ ФАЙЛЫ:")
            removed.sorted().take(200).forEach { appendLine("- $it") }
            appendLine()
            appendLine("ИЗМЕНЁННЫЕ ФАЙЛЫ:")
            changed.sorted().take(200).forEach { appendLine("* $it") }
        }

        try {
            File(resultDir ?: filesDir, "compare_report.txt")
                .writeText(report)
        } catch (_: Exception) {
        }

        showResult(report)
    }

    private fun sha256(file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest()
    }

    private fun createExport() {
        if (resultDir == null || allFiles().isEmpty()) {
            showResult("Нет файлов для экспорта.")
            return
        }

        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/zip"
            putExtra(
                Intent.EXTRA_TITLE,
                "BEBEBE_X_4.0_results.zip"
            )
        }

        startActivityForResult(intent, CREATE_ZIP)
    }

    private fun writeExport(uri: Uri) {
        Thread {
            try {
                val root = resultDir
                    ?: error("Нет папки с результатами")

                val files = root.walkTopDown()
                    .filter { it.isFile }
                    .toList()

                var entries = 0
                var bytes = 0L

                val output = contentResolver.openOutputStream(uri)
                    ?: error("Не удалось создать ZIP")

                ZipOutputStream(BufferedOutputStream(output)).use { zip ->
                    files.forEach { file ->
                        val relative = file.relativeTo(root)
                            .path
                            .replace('\\', '/')

                        zip.putNextEntry(ZipEntry(relative))

                        file.inputStream().use { input ->
                            val buffer = ByteArray(8192)

                            while (true) {
                                val count = input.read(buffer)
                                if (count < 0) break

                                zip.write(buffer, 0, count)
                                bytes += count
                            }
                        }

                        zip.closeEntry()
                        entries++
                    }
                }

                showResult(
                    """
                    ЭКСПОРТ ЗАВЕРШЁН

                    Файлов в ZIP: $entries
                    Записано данных: ${bytes / 1024 / 1024} МБ

                    Архив сохранён.
                    """.trimIndent()
                )

            } catch (e: Exception) {
                showResult("Ошибка экспорта: ${e.message}")
            }
        }.start()
    }

    companion object {
        private const val PICK_FILE = 100
        private const val PICK_FIRST = 101
        private const val PICK_SECOND = 102
        private const val CREATE_ZIP = 103

        private const val MAX_BYTES = 512L * 1024L * 1024L
    }
}
