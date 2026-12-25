package com.bebebe.x

import android.app.AlertDialog
import android.app.Activity
import android.app.ActivityManager
import android.os.Bundle
import android.content.Intent
import android.net.Uri
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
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
import org.jetbrains.java.decompiler.main.Fernflower
import org.jetbrains.java.decompiler.main.extern.IFernflowerLogger
import org.jetbrains.java.decompiler.main.decompiler.DirectoryResultSaver
import com.strobel.assembler.metadata.ArrayTypeLoader
import com.strobel.assembler.metadata.CompositeTypeLoader
import com.strobel.assembler.metadata.JarTypeLoader
import java.util.jar.JarFile
import java.util.concurrent.atomic.AtomicBoolean
import com.strobel.decompiler.Decompiler as ProcyonDecompiler
import com.strobel.decompiler.DecompilerSettings
import com.strobel.decompiler.PlainTextOutput
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.json.JSONArray
import org.json.JSONObject
import org.jetbrains.java.decompiler.struct.StructClass
import org.jetbrains.java.decompiler.struct.StructContext
import org.jetbrains.java.decompiler.util.DataInputFullStream

// BEBEBE X 5.0.9: Android-safe runtime lookup and indexed Procyon class loading.
class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var log: TextView
    private lateinit var searchInput: EditText
    private lateinit var exportButton: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var progressTitle: TextView
    private lateinit var progressCount: TextView
    private lateinit var progressPercent: TextView
    private lateinit var progressEta: TextView
    private var taskStartedAtMs: Long = 0L
    private var selectedProcessingMode = 0
    private var currentStageCount = 4

    private var resultDir: File? = null
    private var resourceExportDir: File? = null
    private var firstCompareDir: File? = null
    private var secondCompareDir: File? = null
    private var sourceName = "archive"

    private val purple = Color.rgb(177, 105, 255)
    private val dark = Color.rgb(10, 11, 22)
    private val panel = Color.rgb(22, 24, 43)
    private val muted = Color.rgb(164, 169, 190)
    private val cyan = Color.rgb(87, 220, 230)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installCrashDiagnosticsHandler()

        window.statusBarColor = dark
        window.navigationBarColor = dark

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(12))
            setBackgroundColor(dark)
        }

        val scroll = ScrollView(this).apply {
            clipToPadding = false
            isFillViewport = true
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 0, 0, dp(18))
        }
        scroll.addView(content)

        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(22), dp(22), dp(22))
            background = rounded(
                intArrayOf(Color.rgb(73, 42, 132), Color.rgb(31, 51, 105), Color.rgb(15, 91, 112)),
                dp(26).toFloat()
            )
            elevation = dp(5).toFloat()
        }
        val brandLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val brand = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        brand.addView(label("BEBEBE X", 29f, Color.WHITE, true))
        brand.addView(label("ANDROID REVERSE TOOLKIT", 10f, Color.rgb(174, 237, 245), true))
        brandLine.addView(brand, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val versionPill = TextView(this).apply {
            text = "5.5 MAX"
            textSize = 11f
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = rounded(intArrayOf(Color.argb(65, 255, 255, 255), Color.argb(35, 255, 255, 255)), dp(30).toFloat())
        }
        brandLine.addView(versionPill)
        hero.addView(brandLine)
        hero.addView(label("Извлечение  •  декомпиляция  •  анализ", 13f, Color.rgb(235, 239, 255)).apply {
            setPadding(0, dp(14), 0, dp(2))
        })
        content.addView(hero, matchWrap().apply { bottomMargin = dp(10) })

        val progressCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(15))
            background = rounded(intArrayOf(Color.rgb(26, 31, 55), Color.rgb(19, 27, 47)), dp(20).toFloat())
            elevation = dp(2).toFloat()
        }
        val progressHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        progressTitle = label("Система готова", 14f, Color.WHITE, true)
        progressHeader.addView(progressTitle, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        progressPercent = label("0%", 18f, cyan, true)
        progressHeader.addView(progressPercent)
        progressCard.addView(progressHeader)
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(cyan)
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(Color.rgb(53, 61, 88))
            setPadding(0, 0, 0, 0)
        }
        progressCard.addView(progressBar, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(7)
        ).apply { topMargin = dp(10); bottomMargin = dp(7) })
        progressCount = label("Ожидание задачи", 11f, muted)
        progressCard.addView(progressCount)
        progressEta = label("Оставшееся время: —", 11f, cyan)
        progressCard.addView(progressEta)
        content.addView(progressCard, matchWrap().apply { bottomMargin = dp(7) })

        val modeCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(10), dp(15), dp(10))
            background = rounded(intArrayOf(Color.rgb(27, 32, 55), Color.rgb(19, 27, 47)), dp(16).toFloat())
        }
        val modeTitle = label("РЕЖИМ ОБРАБОТКИ", 10f, muted, true)
        modeCard.addView(modeTitle)
        val modeChoices = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
        }
        val modeLabels = listOf(
            "Быстрый · CFR + ASM",
            "Vineflower отдельно · CFR + Vineflower + ASM",
            "Procyon отдельно · CFR + Procyon + ASM",
            "Полный · CFR + Vineflower + Procyon + ASM"
        )
        modeLabels.forEachIndexed { index, caption ->
            modeChoices.addView(RadioButton(this).apply {
                text = caption
                textSize = 12f
                setTextColor(Color.WHITE)
                buttonTintList = android.content.res.ColorStateList.valueOf(cyan)
                id = 7100 + index
                isChecked = index == selectedProcessingMode
            })
        }
        modeChoices.setOnCheckedChangeListener { _, checkedId ->
            selectedProcessingMode = (checkedId - 7100).coerceIn(0, 3)
        }
        modeCard.addView(modeChoices)
        content.addView(modeCard, matchWrap().apply { bottomMargin = dp(8) })
        content.addView(sectionTitle("ИНСТРУМЕНТЫ"))

        addButton(content, "Выбрать APK / JAR / ZIP") {
            pickArchive(PICK_FILE)
        }

        addButton(content, "Извлечь ресурсы JAR") {
            pickArchive(PICK_RESOURCES)
        }

        addButton(content, "Сохранить ресурсы ZIP") {
            createResourceExport()
        }

        addButton(content, "Сохранить журнал вылета") {
            createCrashLogExport()
        }

        addButton(content, "Сохранить журнал CFR") {
            createCfrMonitorExport()
        }

        addButton(content, "Просмотр файлов") {
            showFiles()
        }

        addButton(content, "Просмотр Java-кода") {
            showJavaFiles()
        }

        addButton(content, "Восстановить Gradle-проект") {
            createRecoveredProject()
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

        addButton(content, "Проверить Rust-ядро") {
            try {
                val version = RustBridge.nativeVersion()
                log.append("\nRust JNI: $version")
                Toast.makeText(this, "Rust-ядро подключено", Toast.LENGTH_SHORT).show()
            } catch (error: Throwable) {
                val message = error.message ?: error.javaClass.simpleName
                log.append("\nRust JNI недоступен: $message")
                Toast.makeText(this, "Ошибка загрузки Rust-ядра", Toast.LENGTH_LONG).show()
            }
        }

        addButton(content, "Анализ защиты · без блокировки обработки") {
            analyzeProtection()
        }

        addButton(content, "Найти категории модулей чита") {
            analyzeModuleCategories()
        }

        addButton(content, "Сравнить два архива") {
            pickArchive(PICK_FIRST)
        }

        content.addView(sectionTitle("РЕЗУЛЬТАТЫ И ЭКСПОРТ"))
        exportButton = Button(this).apply {
            text = "Экспортировать ZIP"
            isEnabled = false
            setTextColor(Color.WHITE)
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            isAllCaps = false
            background = rounded(intArrayOf(Color.rgb(116, 67, 196), Color.rgb(72, 83, 190)), dp(15).toFloat())
            setPadding(dp(12), dp(5), dp(12), dp(5))
            setOnClickListener { createExport() }
        }
        content.addView(exportButton, matchWrap())

        status = label("Ожидание файла…", 14f, cyan, true).apply {
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = rounded(intArrayOf(panel, panel), dp(14).toFloat())
        }
        content.addView(status, matchWrap())

        content.addView(sectionTitle("ПОИСК ПО ФАЙЛАМ"))
        searchInput = EditText(this).apply {
            hint = "Введите текст для поиска"
            setTextColor(Color.WHITE)
            setHintTextColor(muted)
            textSize = 14f
            setSingleLine(true)
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = rounded(intArrayOf(panel, panel), dp(13).toFloat())
        }
        content.addView(searchInput, matchWrap())

        content.addView(sectionTitle("ЖУРНАЛ РАБОТЫ"))

        addButton(content, "Копировать результаты") {
            val resultText = log.text?.toString().orEmpty()
            if (resultText.isBlank()) {
                Toast.makeText(this, "Нет текста для копирования", Toast.LENGTH_SHORT).show()
            } else {
                val clipboard = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
                clipboard.setPrimaryClip(
                    android.content.ClipData.newPlainText("BEBEBE X результаты", resultText)
                )
                Toast.makeText(this, "Результаты скопированы", Toast.LENGTH_SHORT).show()
            }
        }

        log = label("BEBEBE X готов к работе.", 12f, Color.rgb(213, 216, 231)).apply {
            setTextIsSelectable(true)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = rounded(intArrayOf(Color.rgb(17, 19, 34), Color.rgb(17, 19, 34)), dp(14).toFloat())
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        content.addView(log, matchWrap())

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

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density + 0.5f).toInt()

    private fun rounded(colors: IntArray, radius: Float): GradientDrawable =
        GradientDrawable(
            if (colors.size > 1) GradientDrawable.Orientation.TL_BR else GradientDrawable.Orientation.LEFT_RIGHT,
            colors
        ).apply { cornerRadius = radius }

    private fun sectionTitle(value: String): TextView =
        label(value, 11f, muted, true).apply {
            letterSpacing = 0.12f
            setPadding(dp(2), dp(16), dp(2), dp(6))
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
            if (bold) setTypeface(null, Typeface.BOLD)
            setPadding(0, dp(5), 0, dp(5))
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
        val glyph = when {
            title.contains("Выбрать") -> "＋"
            title.contains("файлов") -> "▤"
            title.contains("Java") -> "⌘"
            title.contains("Gradle") -> "▧"
            title.contains("поиск", true) -> "⌕"
            title.contains("зависим") -> "⇄"
            title.contains("статист") -> "▥"
            title.contains("Сравнить") -> "⇆"
            else -> "›"
        }
        val button = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(15), dp(11), dp(15), dp(11))
            background = rounded(
                intArrayOf(Color.rgb(34, 39, 67), Color.rgb(22, 30, 52)),
                dp(17).toFloat()
            )
            elevation = dp(2).toFloat()
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val icon = TextView(this).apply {
            text = glyph
            textSize = 20f
            gravity = Gravity.CENTER
            setTextColor(if (title.contains("Выбрать")) cyan else Color.rgb(190, 160, 255))
            background = rounded(
                intArrayOf(Color.argb(42, 139, 119, 255), Color.argb(22, 75, 190, 220)),
                dp(12).toFloat()
            )
        }
        button.addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)))
        val caption = label(title, 14f, Color.rgb(245, 246, 255), true).apply {
            setPadding(dp(13), 0, dp(4), 0)
        }
        button.addView(caption, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val arrow = label("›", 25f, muted, false)
        button.addView(arrow)
        parent.addView(button, matchWrap().apply { bottomMargin = dp(4) })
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

    private fun updateProgress(
        stage: String,
        current: Int,
        total: Int,
        stageIndex: Int,
        stageCount: Int = currentStageCount
    ) {
        val safeTotal = total.coerceAtLeast(1)
        val safeCurrent = current.coerceIn(0, safeTotal)
        val stageFraction = safeCurrent.toFloat() / safeTotal.toFloat()
        val overallFraction = (((stageIndex - 1).coerceAtLeast(0) + stageFraction) /
            stageCount.coerceAtLeast(1)).coerceIn(0f, 0.999f)
        val overall = (overallFraction * 100f).toInt().coerceIn(0, 99)
        val elapsedMs = if (taskStartedAtMs > 0L) System.currentTimeMillis() - taskStartedAtMs else 0L
        val etaText = if (elapsedMs > 1000L && overallFraction > 0.01f) {
            val remainingMs = (elapsedMs * (1f - overallFraction) / overallFraction).toLong()
            "Осталось примерно: " + formatDuration(remainingMs)
        } else "Оставшееся время: рассчитывается…"
        runOnUiThread {
            progressTitle.text = stage
            progressPercent.text = "$overall%"
            progressBar.progress = overall
            progressCount.text = "$safeCurrent / $total элементов этапа"
            progressEta.text = etaText
        }
    }

    private fun formatDuration(milliseconds: Long): String {
        val seconds = (milliseconds / 1000L).coerceAtLeast(0L)
        val hours = seconds / 3600L
        val minutes = (seconds % 3600L) / 60L
        val secs = seconds % 60L
        return when {
            hours > 0 -> "${hours} ч ${minutes} мин"
            minutes > 0 -> "${minutes} мин ${secs} сек"
            else -> "${secs} сек"
        }
    }

    private fun finishProgress(message: String) {
        runOnUiThread {
            progressTitle.text = message
            progressPercent.text = "100%"
            progressBar.progress = 100
            progressCount.text = "Все этапы завершены"
            progressEta.text = "Оставшееся время: 0 сек"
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
            PICK_RESOURCES -> processResourceArchive(uri)
            PICK_FIRST -> {
                processCompareFirst(uri)
            }
            PICK_SECOND -> {
                processCompareSecond(uri)
            }
            CREATE_ZIP -> writeExport(uri)
            CREATE_RESOURCE_ZIP -> writeResourceExport(uri)
            CREATE_CRASH_LOG -> writeCrashLogExport(uri)
            CREATE_CFR_MONITOR -> writeCfrMonitorExport(uri)
        }
    }

    private fun createCfrMonitorExport() {
        val source = resultDir?.let { File(it, "cfr_monitor.txt") }
        if (source == null || !source.isFile || source.length() == 0L) {
            showResult("Журнал CFR пока не найден. Сначала запусти анализ CFR; файл появится в папке результатов.")
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
            putExtra(Intent.EXTRA_TITLE, "BEBEBE_X_cfr_monitor.txt")
        }
        startActivityForResult(intent, CREATE_CFR_MONITOR)
    }

    private fun writeCfrMonitorExport(uri: Uri) {
        Thread {
            try {
                val source = resultDir?.let { File(it, "cfr_monitor.txt") }
                    ?: error("Папка результатов не найдена")
                if (!source.isFile) error("Файл cfr_monitor.txt не найден")
                contentResolver.openOutputStream(uri)?.use { output ->
                    source.inputStream().use { input -> input.copyTo(output) }
                } ?: error("Не удалось открыть файл для записи")
                runOnUiThread {
                    setStatus("Журнал CFR сохранён")
                    showResult("Файл BEBEBE_X_cfr_monitor.txt сохранён.")
                }
            } catch (e: Exception) {
                runOnUiThread { showResult("Ошибка сохранения журнала CFR: ${e.message}") }
            }
        }.start()
    }

    private fun installCrashDiagnosticsHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val crashFile = File(filesDir, "bebebe_crash_log.txt")
                crashFile.appendText(
                    "\n=== APP CRASH ===\n" +
                    "time=${java.util.Date()}\nthread=${thread.name}\n" +
                    throwable.stackTraceToString() + "\n"
                )
            } catch (_: Throwable) { }
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun createCrashLogExport() {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
            putExtra(Intent.EXTRA_TITLE, "BEBEBE_X_crash_log.txt")
        }
        startActivityForResult(intent, CREATE_CRASH_LOG)
    }

    private fun writeCrashLogExport(uri: Uri) {
        Thread {
            try {
                val file = File(filesDir, "bebebe_crash_log.txt")
                val content = if (file.isFile) file.readText()
                    else "Журнал аварийного завершения пока пуст."
                contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                    it.write(content)
                } ?: error("Не удалось открыть файл для записи")
                runOnUiThread {
                    setStatus("Журнал вылета сохранён")
                    showResult("Файл BEBEBE_X_crash_log.txt сохранён.")
                }
            } catch (e: Exception) {
                runOnUiThread { showResult("Ошибка сохранения журнала: ${e.message}") }
            }
        }.start()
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
        destination: File,
        onProgress: ((Int, Int) -> Unit)? = null
    ): Int {
        if (destination.exists()) {
            check(destination.deleteRecursively()) {
                "Не удалось очистить папку"
            }
        }
        check(destination.mkdirs() || destination.isDirectory)

        // Copy the provider stream to a seekable file first. ZipFile reads the
        // central directory and is more reliable for APK/JAR/ZIP providers.
        val archiveCopy = File(cacheDir, "bebebe_import_${System.currentTimeMillis()}.zip")
        try {
            val raw = contentResolver.openInputStream(uri)
                ?: error("Не удалось открыть выбранный файл")
            raw.use { input ->
                FileOutputStream(archiveCopy).use { output ->
                    input.copyTo(output)
                }
            }

            require(archiveCopy.length() >= 22L) {
                "Файл слишком мал или не является ZIP/JAR/APK"
            }

            var count = 0
            var totalBytes = 0L
            ZipFile(archiveCopy).use { zip ->
                val entries = zip.entries()
                val totalEntries = zip.size().coerceAtLeast(1)
                var completedEntries = 0
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val safe = safePath(entry.name)
                    if (safe == null) {
                        completedEntries++
                        onProgress?.invoke(completedEntries, totalEntries)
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
                        completedEntries++
                        onProgress?.invoke(completedEntries, totalEntries)
                        continue
                    }

                    check(output.parentFile?.let {
                        it.mkdirs() || it.isDirectory
                    } ?: false)

                    zip.getInputStream(entry).use { input ->
                        FileOutputStream(output).use { stream ->
                            val buffer = ByteArray(8192)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                totalBytes += n
                                require(totalBytes <= MAX_BYTES) {
                                    "Превышен лимит 512 МБ"
                                }
                                stream.write(buffer, 0, n)
                            }
                        }
                    }
                    count++
                    completedEntries++
                    onProgress?.invoke(completedEntries, totalEntries)
                }
            }

            // Run the Rust inventory against the original seekable archive before cleanup.
            // Failure is recorded but does not block the existing Java decompilation path.
            try {
                val rustInventory = RustBridge.nativeInspectArchive(archiveCopy.absolutePath)
                File(destination, "rust_archive_inventory.json").writeText(
                    runCatching { JSONObject(rustInventory).toString(2) }.getOrDefault(rustInventory)
                )

                // Rust performs bounded, read-only JVM CLASS metadata inspection and
                // heuristic protection indicator scanning. Keep it separate from
                // the Java decompiler outputs and never block decompilation on errors.
                try {
                    val rustAnalysis = RustBridge.nativeAnalyzeArchive(archiveCopy.absolutePath)
                    File(destination, "rust_class_analysis.json").writeText(
                        runCatching { JSONObject(rustAnalysis).toString(2) }.getOrDefault(rustAnalysis)
                    )
                } catch (analysisError: Throwable) {
                    val failure = JSONObject().put(
                        "error",
                        analysisError.message ?: analysisError.javaClass.simpleName
                    )
                    File(destination, "rust_class_analysis.json").writeText(failure.toString(2))
                }
            } catch (error: Throwable) {
                val failure = JSONObject().put(
                    "error",
                    error.message ?: error.javaClass.simpleName
                )
                File(destination, "rust_archive_inventory.json").writeText(failure.toString(2))
            }

            require(count > 0) {
                "В выбранном файле не найдено записей ZIP. Проверь, что выбран именно исходный .jar/.apk/.zip, а не ярлык или пустой файл."
            }
            return count
        } catch (e: Exception) {
            destination.deleteRecursively()
            throw e
        } finally {
            archiveCopy.delete()
        }
    }

    private fun processArchive(uri: Uri) {
        Thread {
            try {
                taskStartedAtMs = System.currentTimeMillis()
                val runVineflower = selectedProcessingMode == 1 || selectedProcessingMode == 3
                val runProcyon = selectedProcessingMode == 2 || selectedProcessingMode == 3
                val runFullAnalysis = runVineflower && runProcyon
                val optionalEngineCount = (if (runVineflower) 1 else 0) + (if (runProcyon) 1 else 0)
                val asmStage = 3 + optionalEngineCount
                val compareStage = 4 + optionalEngineCount
                currentStageCount = compareStage
                sourceName = queryName(uri)
                setStatus("Распаковка архива…")

                val destination = File(filesDir, "bebebe_output")
                updateProgress("Распаковка архива", 0, 1, 1)
                val extracted = extractArchive(uri, destination) { done, total ->
                    updateProgress("Распаковка архива", done, total, 1)
                }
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
                updateProgress("Подготовка декомпиляции", 0, classFiles.size, 2)

                var decompiled = 0
                var errors = 0
                val cfrDiagnostics = File(destination, "cfr_diagnostics.txt")
                val cfrStartedAt = System.currentTimeMillis()
                var lastCfrSinkAt = cfrStartedAt
                var lastCompletedCfrClass = "ещё нет"
                var lastStartedCfrClass = "ещё нет"
                val runtime = Runtime.getRuntime()
                cfrDiagnostics.writeText(buildString {
                    appendLine("BEBEBE X · CFR diagnostics")
                    appendLine("Archive: $sourceName")
                    appendLine("CLASS files: ${classFiles.size}")
                    appendLine("Started: ${java.util.Date(cfrStartedAt)}")
                    appendLine("Runtime max heap: ${runtime.maxMemory() / 1024 / 1024} MB")
                    appendLine("Output-sink class is the last completed class, not necessarily the currently executing class.")
                    appendLine()
                })
                fun cfrMemorySnapshot(): String {
                    val used = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024
                    val total = runtime.totalMemory() / 1024 / 1024
                    val max = runtime.maxMemory() / 1024 / 1024
                    return "heap=${used}MB/${total}MB, max=${max}MB"
                }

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
                                                    val now = System.currentTimeMillis()
                                                    val elapsedSincePrevious = now - lastCfrSinkAt
                                                    lastCfrSinkAt = now
                                                    lastCompletedCfrClass = className
                                                    if (decompiled == 1 || decompiled % 10 == 0) {
                                                        cfrDiagnostics.appendText(
                                                            "completed=$decompiled/${classFiles.size}; class=$className; " +
                                                            "since_previous_output=${elapsedSincePrevious}ms; ${cfrMemorySnapshot()}\n"
                                                        )
                                                    }
                                                    updateProgress("CFR · готово $decompiled/${classFiles.size}", decompiled + errors, classFiles.size, 2)
                                                }
                                            } else {
                                                synchronized(this@MainActivity) {
                                                    errors++
                                                    updateProgress("CFR · декомпиляция", decompiled + errors, classFiles.size, 2)
                                                }
                                            }
                                        } catch (_: Exception) {
                                            synchronized(this@MainActivity) {
                                                errors++
                                                updateProgress("CFR · декомпиляция", decompiled + errors, classFiles.size, 2)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    val monitorRunning = AtomicBoolean(true)
                    val monitor = Thread {
                        while (monitorRunning.get()) {
                            try {
                                Thread.sleep(2500)
                                if (!monitorRunning.get()) break
                                val snapshot = synchronized(this@MainActivity) {
                                    val memory = ActivityManager.MemoryInfo()
                                    (getSystemService(ACTIVITY_SERVICE) as ActivityManager)
                                        .getMemoryInfo(memory)
                                    "monitor_time=${java.util.Date()}; completed=${decompiled}/${classFiles.size}; " +
                                        "errors=${errors}; last_started=${lastStartedCfrClass}; last_completed=${lastCompletedCfrClass}; " +
                                        "${cfrMemorySnapshot()}; device_available_mb=${memory.availMem / 1024 / 1024}; " +
                                        "low_memory=${memory.lowMemory}\n"
                                }
                                cfrDiagnostics.appendText(snapshot)
                                File(destination, "cfr_monitor.txt").appendText(snapshot)
                            } catch (_: InterruptedException) {
                                break
                            } catch (monitorError: Exception) {
                                try {
                                    cfrDiagnostics.appendText("monitor_error=${monitorError.stackTraceToString()}\n")
                                } catch (_: Exception) { }
                            }
                        }
                    }
                    monitor.start()
                    try {
                        classFiles.forEachIndexed { index, classFile ->
                            lastStartedCfrClass = classFile.name
                            val startLine = "starting_class=${index + 1}/${classFiles.size}; file=${classFile.name}; ${cfrMemorySnapshot()}\n"
                            cfrDiagnostics.appendText(startLine)
                            File(destination, "cfr_monitor.txt").appendText(startLine)
                            try {
                                val driver = CfrDriver.Builder()
                                    .withOptions(options)
                                    .withOutputSink(sinkFactory)
                                    .build()
                                driver.analyse(listOf(classFile.absolutePath))
                            } catch (oom: OutOfMemoryError) {
                                errors++
                                cfrDiagnostics.appendText(
                                    "CLASS_OOM: index=${index + 1}; file=${classFile.name}; " +
                                        "message=${oom.message}; ${cfrMemorySnapshot()}\n" +
                                        oom.stackTraceToString() + "\n"
                                )
                                updateProgress(
                                    "CFR · пропуск класса из-за памяти",
                                    decompiled + errors,
                                    classFiles.size,
                                    2
                                )
                                System.gc()
                            } catch (classError: Exception) {
                                errors++
                                cfrDiagnostics.appendText(
                                    "CLASS_ERROR: index=\${index + 1}; file=\${classFile.name}; " +
                                        "\${classError.stackTraceToString()}\n"
                                )
                                updateProgress(
                                    "CFR · ошибка класса",
                                    decompiled + errors,
                                    classFiles.size,
                                    2
                                )
                            }
                            val heap = Runtime.getRuntime()
                            val heapFreeMb = heap.freeMemory() / 1024 / 1024
                            if ((index + 1) % 5 == 0 || heapFreeMb < 64L) {
                                System.gc()
                                cfrDiagnostics.appendText("gc_after_class=${index + 1}; heap_free_before_gc=${heapFreeMb}MB; ${cfrMemorySnapshot()}\n")
                            }
                        }
                    } catch (e: Exception) {
                        errors++
                        cfrDiagnostics.appendText(
                            "\nCFR EXCEPTION at ${java.util.Date()}: ${e.stackTraceToString()}\n" +
                            "last_completed_class=$lastCompletedCfrClass\n${cfrMemorySnapshot()}\n"
                        )
                        showResult("Ошибка CFR: ${e.message}\nПоследний завершённый класс: $lastCompletedCfrClass\nОтчёт: cfr_diagnostics.txt")
                    } finally {
                        monitorRunning.set(false)
                        monitor.interrupt()
                        try { monitor.join(1000) } catch (_: InterruptedException) { }
                    }
                }

                cfrDiagnostics.appendText(
                    "\nCFR finished: ${java.util.Date()}\n" +
                    "elapsed_ms=${System.currentTimeMillis() - cfrStartedAt}\n" +
                    "decompiled=$decompiled; errors=$errors; last_completed_class=$lastCompletedCfrClass\n" +
                    cfrMemorySnapshot() + "\n"
                )
                updateProgress("CFR · завершено", classFiles.size, classFiles.size, 2)

                // Второй движок: Vineflower. Результаты хранятся отдельно от CFR.
                var vineflowerErrors = 0
                var vineflowerErrorMessage = ""

                val vineflowerDir = File(destination, "decompiled_vineflower")

                if (vineflowerDir.exists()) {
                    vineflowerDir.deleteRecursively()
                }

                if (runVineflower && classFiles.isNotEmpty()) {
                    try {
                        setStatus("Vineflower: обработка ${classFiles.size} CLASS…")
                        updateProgress("Vineflower · анализ", 0, classFiles.size, 3)

                        check(
                            vineflowerDir.mkdirs() || vineflowerDir.isDirectory
                        ) {
                            "Не удалось создать папку Vineflower"
                        }

                        // Use the bundled Java API stubs as a library. Do not construct
                    // StructClass manually: it requires Vineflower's initialized context.
                    val androidApiJar = File(cacheDir, "android-api.jar")
                    if (!androidApiJar.exists()) {
                        assets.open("android-api.jar").use { input ->
                            androidApiJar.outputStream().use { output -> input.copyTo(output) }
                        }
                    }

                    // Construct Fernflower directly so its DecompilerContext exists before
                    // creating Vineflower's fallback sentinel. Builder.build() adds sources
                    // immediately, leaving no opportunity to seed the sentinel on Android.
                    val vineflower = Fernflower(
                        DirectoryResultSaver(vineflowerDir),
                        mapOf("include-runtime" to "0"),
                        IFernflowerLogger.NO_OP
                    )

                    val sentinelField = StructContext::class.java.getDeclaredField("SENTINEL_CLASS")
                    sentinelField.isAccessible = true
                    if (sentinelField.get(null) == null) {
                        val sentinelWriter = ClassWriter(0)
                        sentinelWriter.visit(
                            Opcodes.V1_8,
                            Opcodes.ACC_PUBLIC,
                            "bebebe/internal/MissingClassSentinel",
                            null,
                            "java/lang/Object",
                            null
                        )
                        sentinelWriter.visitEnd()
                        val sentinelClass = StructClass.create(
                            DataInputFullStream(sentinelWriter.toByteArray()),
                            false
                        )
                        sentinelField.set(null, sentinelClass)
                    }

                    classFiles.forEach { vineflower.addSource(it) }
                    vineflower.addLibrary(androidApiJar)
                    jarFiles.forEach { vineflower.addLibrary(it) }

                    // Vineflower processes the archive in one batch. Observe emitted
                    // Java files in parallel to keep the progress indicator alive.
                    val vineflowerRunning = AtomicBoolean(true)
                    val vineflowerMonitor = Thread {
                        while (vineflowerRunning.get()) {
                            val emitted = vineflowerDir.walkTopDown().count {
                                it.isFile && it.extension.equals("java", true)
                            }.coerceIn(0, classFiles.size)
                            updateProgress("Vineflower · декомпиляция", emitted, classFiles.size, 3)
                            try { Thread.sleep(700) } catch (_: InterruptedException) { break }
                        }
                    }
                    vineflowerMonitor.start()
                    try {
                        vineflower.decompileContext()
                    } finally {
                        vineflowerRunning.set(false)
                        vineflowerMonitor.join(1500)
                        vineflower.clearContext()
                    }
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

                if (runVineflower) updateProgress("Vineflower · завершено", classFiles.size, classFiles.size, 3)

                // Третий движок: Procyon. Каждый CLASS обрабатывается отдельно.
                var procyonCount = 0
                var procyonErrors = 0
                var procyonFallbacks = 0
                val procyonDir = File(destination, "decompiled_procyon")

                if (procyonDir.exists()) {
                    procyonDir.deleteRecursively()
                }
                check(procyonDir.mkdirs() || procyonDir.isDirectory) {
                    "Не удалось создать папку Procyon"
                }

                val procyonErrorDetails = StringBuilder()

                if (runProcyon) {
                val androidApiJar = File(cacheDir, "android-api.jar")
                if (!androidApiJar.exists()) {
                    assets.open("android-api.jar").use { input ->
                        androidApiJar.outputStream().use { output -> input.copyTo(output) }
                    }
                }

                // Rebuild the archive index for every imported input; never reuse stale classes.
                val classIndexJar = File(cacheDir, "procyon-class-index.jar")
                if (classIndexJar.exists()) {
                    check(classIndexJar.delete()) { "Не удалось обновить индекс классов Procyon" }
                }
                ZipOutputStream(BufferedOutputStream(FileOutputStream(classIndexJar))).use { zip ->
                    classFiles.forEach { indexedClass ->
                        val entryName = indexedClass.relativeTo(destination).path
                            .replace(File.separatorChar, '/')
                        zip.putNextEntry(ZipEntry(entryName))
                        indexedClass.inputStream().use { input -> input.copyTo(zip) }
                        zip.closeEntry()
                    }
                }

                classFiles.forEachIndexed { index, classFile ->
                    val openedProcyonJars = mutableListOf<JarFile>()
                    try {
                        if (index % 5 == 0 || index == classFiles.lastIndex) {
                            setStatus("Procyon: ${index + 1}/${classFiles.size} CLASS…")
                            updateProgress("Procyon · декомпиляция", index + 1, classFiles.size, if (runVineflower) 4 else 3)
                        }

                        // Android не предоставляет стандартный JDK ClasspathTypeLoader
                        // (он зависит от sun.misc.URLClassPath). Загружаем целевой CLASS
                        val classBytes = classFile.readBytes()
                        val internalName = ClassReader(classBytes).className
                        val procyonSettings = DecompilerSettings.javaDefaults()
                        val typeLoaders = mutableListOf<com.strobel.assembler.metadata.ITypeLoader>()
                        typeLoaders.add(ArrayTypeLoader(classBytes))
                        typeLoaders.add(
                            JarTypeLoader(JarFile(classIndexJar).also { openedProcyonJars.add(it) })
                        )
                        typeLoaders.add(
                            JarTypeLoader(JarFile(androidApiJar).also { openedProcyonJars.add(it) })
                        )
                        jarFiles.forEach { dependencyJar ->
                            runCatching {
                                val opened = JarFile(dependencyJar)
                                openedProcyonJars.add(opened)
                                typeLoaders.add(JarTypeLoader(opened))
                            }
                        }

                        // Resolve the target class, all archive classes, Android API stubs,
                        // and nested dependency JARs through one ordered loader.
                        procyonSettings.typeLoader =
                            CompositeTypeLoader(*typeLoaders.toTypedArray())

                        val writer = StringWriter()
                        val textOutput = PlainTextOutput(writer)
                        ProcyonDecompiler.decompile(
                            internalName,
                            textOutput,
                            procyonSettings
                        )
                        val javaCode = writer.toString()

                        if (javaCode.isNotBlank()) {
                            val packageName = Regex(
                                """(?m)^\s*package\s+([A-Za-z0-9_$.]+)\s*;"""
                            ).find(javaCode)?.groupValues?.get(1)

                            val fallbackPackage = classFile.parentFile
                                ?.relativeTo(destination)
                                ?.path
                                ?.replace(File.separatorChar, '/')
                                ?.replace('/', '.')

                            val packagePath = (packageName ?: fallbackPackage)
                                ?.split('.')
                                ?.filter { it.isNotBlank() && it != "." }
                                ?.joinToString("/") { part ->
                                    part.replace(Regex("[^A-Za-z0-9_$]"), "_")
                                }
                                .orEmpty()

                            val simpleName = classFile.nameWithoutExtension
                                .replace(Regex("[^A-Za-z0-9_$]"), "_")
                                .ifBlank { "Unknown_${index}" }

                            val relativePath = listOf(
                                packagePath,
                                "$simpleName.java"
                            ).filter { it.isNotBlank() }.joinToString("/")

                            val output = File(procyonDir, relativePath)
                            check(
                                output.canonicalPath.startsWith(
                                    procyonDir.canonicalPath + File.separator
                                )
                            ) {
                                "Недопустимый путь результата Procyon"
                            }
                            output.parentFile?.mkdirs()
                            output.writeText(javaCode)
                            procyonCount++
                        } else {
                            procyonErrors++
                        }
                    } catch (e: Throwable) {
                        procyonErrors++
                        // Preserve a fallback Java source when Procyon hits an unsupported
                        // invokedynamic/AST pattern in an individual class.
                        try {
                            val fallbackRelative = classFile.relativeTo(destination).path
                                .substringBeforeLast('.', classFile.name) + ".java"
                            val fallback = listOf(
                                File(vineflowerDir, fallbackRelative),
                                File(javaDir, fallbackRelative)
                            ).firstOrNull { it.isFile }
                            if (fallback != null) {
                                val output = File(procyonDir, fallbackRelative)
                                output.parentFile?.mkdirs()
                                fallback.copyTo(output, overwrite = true)
                                procyonFallbacks++
                            }
                        } catch (_: Exception) { }
                        if (procyonErrors <= 5) {
                            procyonErrorDetails.appendLine("CLASS: ${classFile.relativeTo(destination).path}")
                            procyonErrorDetails.appendLine(e.stackTraceToString())
                            procyonErrorDetails.appendLine()
                        }
                    } finally {
                        openedProcyonJars.forEach { jar -> runCatching { jar.close() } }
                    }
                }

                }

                if (procyonErrorDetails.isNotBlank()) {
                    File(destination, "procyon_errors.txt").writeText(procyonErrorDetails.toString())
                }

                if (runProcyon) updateProgress("Procyon · завершено", classFiles.size, classFiles.size, if (runVineflower) 4 else 3)

                // ASM: проверка структуры каждого class-файла без исполнения кода.
                var asmOk = 0
                var asmErrors = 0
                val asmReport = File(destination, "asm_analysis.csv")
                asmReport.bufferedWriter().use { out ->
                    out.appendLine("file,class_name,major_version,access,super_name,interfaces,fields,methods,status")
                    classFiles.forEachIndexed { asmIndex, classFile ->
                        if (asmIndex % 10 == 0 || asmIndex == classFiles.lastIndex) {
                            updateProgress("ASM · проверка байткода", asmIndex + 1, classFiles.size, asmStage)
                        }
                        val relative = classFile.relativeTo(destination).path
                            .replace(",", "_")
                        try {
                            val node = ClassNode(Opcodes.ASM9)
                            ClassReader(classFile.readBytes()).accept(node, 0)
                            val row = listOf(
                                relative,
                                node.name ?: "",
                                (node.version and 0xFFFF).toString(),
                                node.access.toString(),
                                node.superName ?: "",
                                node.interfaces?.joinToString("|") ?: "",
                                node.fields?.size?.toString() ?: "0",
                                node.methods?.size?.toString() ?: "0",
                                "OK"
                            ).joinToString(",") { value ->
                                "\"" + value.replace("\"", "\"\"") + "\""
                            }
                            out.appendLine(row)
                            asmOk++
                        } catch (e: Throwable) {
                            val row = listOf(
                                relative,
                                "",
                                "",
                                "",
                                "",
                                "",
                                "",
                                "",
                                "ERROR: ${e.javaClass.simpleName}"
                            ).joinToString(",") { value ->
                                "\"" + value.replace("\"", "\"\"") + "\""
                            }
                            out.appendLine(row)
                            asmErrors++
                        }
                    }
                }

                updateProgress("ASM · завершено", classFiles.size, classFiles.size, asmStage)

                // Сопоставление результатов трёх декомпиляторов.
                // Все исходные варианты сохраняются; decompiled_best содержит выбор эвристики.
                val bestDir = File(destination, "decompiled_best")
                if (bestDir.exists()) bestDir.deleteRecursively()
                check(bestDir.mkdirs() || bestDir.isDirectory)

                fun javaMap(root: File): Map<String, File> {
                    if (!root.exists()) return emptyMap()
                    return root.walkTopDown()
                        .filter { it.isFile && it.extension.equals("java", true) }
                        .associateBy { it.relativeTo(root).path.replace(File.separatorChar, '/') }
                }

                fun qualityScore(file: File): Int {
                    val source = file.readText(Charsets.UTF_8)
                    val nonEmptyLines = source.lineSequence().count { it.isNotBlank() }
                    val typeDeclarations = Regex("""\b(class|interface|enum|record)\b""")
                        .findAll(source).count()
                    val warningCount = Regex(
                        """(?i)(decompilation failed|could not load|error decompiling|unsupported feature)"""
                    ).findAll(source).count()
                    return nonEmptyLines +
                        (source.length / 80).coerceAtMost(2000) +
                        typeDeclarations * 25 -
                        warningCount * 250
                }

                val cfrMap = javaMap(javaDir)
                val vineflowerMap = javaMap(vineflowerDir)
                val procyonMap = javaMap(procyonDir)
                val allJavaPaths = (cfrMap.keys + vineflowerMap.keys + procyonMap.keys).toSortedSet()
                var bestCount = 0
                var comparisonRows = 0

                val comparisonReport = File(destination, "engine_comparison.csv")
                comparisonReport.bufferedWriter().use { out ->
                    out.appendLine("java_path,cfr_score,vineflower_score,procyon_score,selected_engine")
                    allJavaPaths.forEachIndexed { compareIndex, relative ->
                        if (compareIndex % 10 == 0 || compareIndex == allJavaPaths.size - 1) {
                            updateProgress("Сравнение результатов", compareIndex + 1, allJavaPaths.size, compareStage)
                        }
                        val candidates = listOf(
                            "CFR" to cfrMap[relative],
                            "Vineflower" to vineflowerMap[relative],
                            "Procyon" to procyonMap[relative]
                        ).mapNotNull { (engine, file) ->
                            file?.let {
                                try {
                                    Triple(engine, it, qualityScore(it))
                                } catch (_: Throwable) {
                                    null
                                }
                            }
                        }

                        if (candidates.isNotEmpty()) {
                            val winner = candidates.maxByOrNull { it.third }!!
                            val output = File(bestDir, relative)
                            output.parentFile?.mkdirs()
                            winner.second.copyTo(output, overwrite = true)
                            bestCount++

                            val row = listOf(
                                relative,
                                cfrMap[relative]?.let { runCatching { qualityScore(it) }.getOrNull()?.toString() } ?: "",
                                vineflowerMap[relative]?.let { runCatching { qualityScore(it) }.getOrNull()?.toString() } ?: "",
                                procyonMap[relative]?.let { runCatching { qualityScore(it) }.getOrNull()?.toString() } ?: "",
                                winner.first
                            ).joinToString(",") { value ->
                                "\"" + value.replace("\"", "\"\"") + "\""
                            }
                            out.appendLine(row)
                            comparisonRows++
                        }
                    }
                }

                val javaCount = javaDir.walkTopDown()
                    .count { it.isFile && it.extension.equals("java", true) }

                runOnUiThread {
                    exportButton.isEnabled = true
                }

                setStatus("Обработка завершена")
                finishProgress("Обработка завершена")
                showResult(
                    """
                    BEBEBE X 5.5.0

                    Исходный файл: $sourceName

                    Извлечено файлов: $extracted
                    Найдено CLASS: ${classFiles.size}
                    Найдено JAR: ${jarFiles.size}
                    Декомпилировано Java: $javaCount
                    Ошибок CFR: $errors

                    Java от Vineflower: $vineflowerCount
                    Режим: ${listOf("Быстрый", "Vineflower отдельно", "Procyon отдельно", "Полный анализ")[selectedProcessingMode]}
                    Ошибок Vineflower: $vineflowerErrors
                    Java от Procyon: $procyonCount
                    Ошибок Procyon: $procyonErrors
                    Резервных Java для Procyon: $procyonFallbacks

                    ASM: проверено $asmOk, ошибок $asmErrors
                    Лучших Java-файлов: $bestCount
                    Сравнено результатов: $comparisonRows

                    Результаты движков:
                    decompiled/ — CFR
                    decompiled_vineflower/ — Vineflower
                    decompiled_procyon/ — Procyon
                    decompiled_best/ — автоматический выбор
                    engine_comparison.csv — оценка вариантов
                    asm_analysis.csv — анализ байткода

                    ${if (vineflowerErrorMessage.isNotBlank()) "ОШИБКА VINEFLOWER:\\n$vineflowerErrorMessage" else ""}
                    ${if (procyonErrorDetails.isNotBlank()) "ОШИБКИ PROCYON (первые записи):\\n" + procyonErrorDetails.lines().take(18).joinToString("\\n") else ""}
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
        val allJavaFiles = files.filter { it.extension.equals("java", true) }
        val bestJavaDir = File(resultDir!!, "decompiled_best")
        val javaFiles = if (bestJavaDir.exists()) {
            bestJavaDir.walkTopDown()
                .filter { it.isFile && it.extension.equals("java", true) }
                .toList()
        } else {
            allJavaFiles
        }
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
            appendLine("РАСШИРЕННАЯ СТАТИСТИКА BEBEBE X 5.5.0")
            appendLine()
            appendLine("Всего файлов: ${files.size}")
            appendLine("CLASS-файлов: $classes")
            appendLine("Всего Java-вариантов от движков: ${allJavaFiles.size}")
            appendLine("Файлов в decompiled_best: $decompiled")
            appendLine("Успешно декомпилировано (оценка): $decompiled")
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


    private fun analyzeProtection() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери и обработай APK, JAR или ZIP.")
            return
        }
        Thread {
            try {
                setStatus("Глубокий статический анализ CLASS…")
                val files = root.walkTopDown()
                    .filter { it.isFile && it.name != "protection_analysis_report.txt" }
                    .toList()
                val classFiles = files.filter { it.extension.equals("class", true) }
                val dexFiles = files.filter { it.extension.equals("dex", true) }
                val indicators = linkedMapOf(
                    "Рефлексия и динамические вызовы" to 0,
                    "Динамическая загрузка кода" to 0,
                    "Проверка отладки / эмулятора" to 0,
                    "Проверка подписи / целостности" to 0,
                    "Криптография и преобразование строк" to 0,
                    "Нативные библиотеки и вызовы" to 0,
                    "Сетевые обращения" to 0,
                    "Признаки обфускации имён" to 0
                )
                val needles = linkedMapOf(
                    "Рефлексия и динамические вызовы" to listOf("java/lang/reflect", "java.lang.reflect", "MethodHandles", "invokedynamic"),
                    "Динамическая загрузка кода" to listOf("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "URLClassLoader", "loadClass"),
                    "Проверка отладки / эмулятора" to listOf("isDebuggerConnected", "waitingForDebugger", "ro.debuggable", "goldfish", "ranchu", "Build.FINGERPRINT"),
                    "Проверка подписи / целостности" to listOf("getSigningInfo", "GET_SIGNATURES", "SigningInfo", "MessageDigest", "PackageManager"),
                    "Криптография и преобразование строк" to listOf("javax/crypto/Cipher", "Cipher.getInstance", "AES/GCM", "SecretKeySpec", "Base64"),
                    "Нативные библиотеки и вызовы" to listOf("System.loadLibrary", "Runtime.load", " native "),
                    "Сетевые обращения" to listOf("HttpURLConnection", "okhttp3", "java/net/Socket", "HttpsURLConnection", "WebSocket")
                )
                val samples = linkedMapOf<String, MutableList<String>>()
                val parsedClasses = mutableListOf<org.objectweb.asm.tree.ClassNode>()
                val parseErrors = mutableListOf<String>()

                classFiles.forEach { file ->
                    try {
                        val node = org.objectweb.asm.tree.ClassNode()
                        org.objectweb.asm.ClassReader(file.readBytes()).accept(
                            node,
                            org.objectweb.asm.ClassReader.SKIP_DEBUG or org.objectweb.asm.ClassReader.SKIP_FRAMES
                        )
                        parsedClasses.add(node)
                    } catch (e: Exception) {
                        if (parseErrors.size < 20) parseErrors.add("${file.relativeTo(root).path}: ${e.javaClass.simpleName}")
                    }
                    val raw = try { String(file.readBytes(), Charsets.ISO_8859_1) } catch (_: Exception) { "" }
                    needles.forEach { (name, terms) ->
                        if (terms.any { raw.contains(it, true) }) {
                            indicators[name] = (indicators[name] ?: 0) + 1
                            val list = samples.getOrPut(name) { mutableListOf() }
                            if (list.size < 12) list.add(file.relativeTo(root).path)
                        }
                    }
                    val shortName = file.nameWithoutExtension
                    if (shortName.length <= 2 || shortName.matches(Regex("[IlO0-9_$]{1,3}"))) {
                        indicators["Признаки обфускации имён"] = (indicators["Признаки обфускации имён"] ?: 0) + 1
                        val list = samples.getOrPut("Признаки обфускации имён") { mutableListOf() }
                        if (list.size < 12) list.add(file.relativeTo(root).path)
                    }
                }

                val knownClassNames = parsedClasses.map { it.name }.toHashSet()
                // Keep only call-graph edges whose exact owner/name/descriptor exists
                // in the parsed archive; class-only matches can otherwise create phantom targets.
                val knownMethodSignatures = parsedClasses.flatMap { node ->
                    val owner = node.name.replace('/', '.')
                    node.methods.map { method -> "$owner.${method.name}${method.desc}" }
                }.toHashSet()
                val knownMethodNamesByOwner = parsedClasses.associate { node ->
                    node.name to node.methods.map { it.name }.toSet()
                }
                var unresolvedInternalMethodReferences = 0
                var unresolvedMissingMethodName = 0
                var unresolvedDescriptorMismatch = 0
                val unresolvedInternalMethodSamples = linkedSetOf<String>()
                val methodFindings = mutableListOf<String>()
                val classLinks = linkedMapOf<String, MutableSet<String>>()
                val methodLinks = linkedMapOf<String, MutableSet<String>>()
                val flaggedMethods = linkedMapOf<String, MutableSet<String>>()
                val methodCategoryCounts = linkedMapOf<String, Int>()
                val methodCategorySamples = linkedMapOf<String, MutableList<String>>()
                val dynamicLinkageFindings = mutableListOf<String>()
                val apiFamilyCounts = linkedMapOf<String, Int>()
                val apiFamilySamples = linkedMapOf<String, MutableList<String>>()
                fun recordApiFamily(family: String, sourceMethod: String, target: String) {
                    apiFamilyCounts[family] = (apiFamilyCounts[family] ?: 0) + 1
                    val samples = apiFamilySamples.getOrPut(family) { mutableListOf() }
                    if (samples.size < 100) {
                        val sample = "$sourceMethod -> $target"
                        if (sample !in samples) samples.add(sample)
                    }
                }
                val bootstrapUsageCounts = linkedMapOf<String, Int>()
                val bootstrapUsageSamples = linkedMapOf<String, MutableList<String>>()
                val bootstrapUsageCallers = linkedMapOf<String, MutableSet<String>>()
                val bootstrapArgumentKindCounts = linkedMapOf<String, Int>()
                val bootstrapArgumentSamples = linkedMapOf<String, MutableList<String>>()
                val bootstrapHandleSamples = mutableListOf<String>()
                var bootstrapHandleCount = 0
                var bootstrapHandleResolvedMethods = 0
                var bootstrapHandleUnresolvedMethods = 0
                var bootstrapHandleFieldReferences = 0
                var dynamicLinkageCount = 0
                val sensitiveTerms = linkedMapOf(
                    "Подпись / целостность" to listOf("getPackageInfo", "getSigningInfo", "hasSigningCertificate", "MessageDigest", "digest", "checkSignatures"),
                    "Отладчик / среда выполнения" to listOf("isDebuggerConnected", "waitingForDebugger", "getprop", "Build.FINGERPRINT", "ro.debuggable"),
                    "Динамическая загрузка" to listOf("loadClass", "DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "System.load", "loadLibrary"),
                    "Рефлексия" to listOf("forName", "getDeclaredMethod", "getDeclaredField", "getMethod", "invoke", "MethodHandles"),
                    "Криптография" to listOf("getInstance", "doFinal", "SecretKeySpec", "Mac"),
                    "Сеть / телеметрия" to listOf("openConnection", "newCall", "execute", "enqueue", "Socket", "connect")
                )

                parsedClasses.forEach { node ->
                    val classDisplay = node.name.replace('/', '.')
                    node.methods.forEach { method ->
                        val hits = linkedMapOf<String, MutableList<String>>()
                        val calledClasses = linkedSetOf<String>()
                        val sourceMethod = "$classDisplay.${method.name}${method.desc}"
                        val calledMethods = linkedSetOf<String>()
                        method.instructions?.toArray()?.forEach { instruction ->
                            if (instruction is org.objectweb.asm.tree.MethodInsnNode) {
                                val owner = instruction.owner
                                val target = owner.replace('/', '.') + "." + instruction.name + instruction.desc
                                when {
                                    owner.startsWith("javax/crypto/") || owner.startsWith("java/security/") ->
                                        recordApiFamily("Криптография / хеширование", sourceMethod, target)
                                    owner.startsWith("java/net/") || owner.startsWith("javax/net/") ||
                                        owner.startsWith("okhttp3/") || owner.startsWith("okio/") ->
                                        recordApiFamily("Сетевые API", sourceMethod, target)
                                    owner.startsWith("java/lang/reflect/") || owner == "java/lang/Class" ||
                                        owner.startsWith("java/lang/invoke/") ->
                                        recordApiFamily("Reflection / MethodHandles", sourceMethod, target)
                                    owner.startsWith("dalvik/system/") || owner == "java/lang/ClassLoader" ||
                                        owner == "java/net/URLClassLoader" ->
                                        recordApiFamily("Загрузка классов", sourceMethod, target)
                                    owner.startsWith("java/io/") || owner.startsWith("java/nio/file/") ->
                                        recordApiFamily("Файловый ввод-вывод", sourceMethod, target)
                                }
                                sensitiveTerms.forEach { (category, terms) ->
                                    if (terms.any { term -> instruction.name.contains(term, true) || owner.contains(term, true) || target.contains(term, true) }) {
                                        hits.getOrPut(category) { mutableListOf() }.add(target)
                                    }
                                }
                                if (knownClassNames.contains(owner)) {
                                    val targetClass = owner.replace('/', '.')
                                    val targetMethod = "$targetClass.${instruction.name}${instruction.desc}"
                                    if (targetMethod in knownMethodSignatures) {
                                        calledMethods.add(targetMethod)
                                    } else {
                                        unresolvedInternalMethodReferences++
                                        if (instruction.name in knownMethodNamesByOwner[owner].orEmpty()) {
                                            unresolvedDescriptorMismatch++
                                        } else {
                                            unresolvedMissingMethodName++
                                        }
                                        if (unresolvedInternalMethodSamples.size < 40) {
                                            unresolvedInternalMethodSamples.add("$sourceMethod -> $targetMethod")
                                        }
                                    }
                                    if (owner != node.name) calledClasses.add(targetClass)
                                }
                            } else if (instruction is org.objectweb.asm.tree.InvokeDynamicInsnNode) {
                                hits.getOrPut("invokedynamic (динамическое связывание)") { mutableListOf() }.add("invokedynamic ${instruction.name}${instruction.desc}")
                                dynamicLinkageCount++
                                val bootstrap = instruction.bsm
                                if (bootstrap.owner == "java/lang/invoke/StringConcatFactory") {
                                    recordApiFamily("invokedynamic: StringConcatFactory", sourceMethod, instruction.name + instruction.desc)
                                } else if (bootstrap.owner == "java/lang/invoke/LambdaMetafactory") {
                                    recordApiFamily("invokedynamic: LambdaMetafactory", sourceMethod, instruction.name + instruction.desc)
                                } else {
                                    recordApiFamily("invokedynamic: прочие bootstrap-цели", sourceMethod, bootstrap.owner + "." + bootstrap.name + bootstrap.desc)
                                }
                                val bootstrapTarget = "${bootstrap.owner.replace('/', '.') }.${bootstrap.name}${bootstrap.desc}"
                                bootstrapUsageCounts[bootstrapTarget] = (bootstrapUsageCounts[bootstrapTarget] ?: 0) + 1
                                val callers = bootstrapUsageCallers.getOrPut(bootstrapTarget) { linkedSetOf() }
                                callers.add(sourceMethod)
                                val bootstrapSamples = bootstrapUsageSamples.getOrPut(bootstrapTarget) { mutableListOf() }
                                if (bootstrapSamples.size < 8 && sourceMethod !in bootstrapSamples) {
                                    bootstrapSamples.add(sourceMethod)
                                }
                                instruction.bsmArgs.forEach { argument ->
                                    if (argument is org.objectweb.asm.Handle) {
                                        bootstrapHandleCount++
                                        val handleOwner = argument.owner.replace('/', '.')
                                        val handleTarget = "$handleOwner.${argument.name}${argument.desc}"
                                        val isFieldHandle = argument.tag in setOf(
                                            org.objectweb.asm.Opcodes.H_GETFIELD,
                                            org.objectweb.asm.Opcodes.H_GETSTATIC,
                                            org.objectweb.asm.Opcodes.H_PUTFIELD,
                                            org.objectweb.asm.Opcodes.H_PUTSTATIC
                                        )
                                        if (isFieldHandle) {
                                            bootstrapHandleFieldReferences++
                                        } else if (handleTarget in knownMethodSignatures) {
                                            bootstrapHandleResolvedMethods++
                                        } else {
                                            bootstrapHandleUnresolvedMethods++
                                        }
                                        if (bootstrapHandleSamples.size < 160) {
                                            val resolution = when {
                                                isFieldHandle -> "ссылка на поле; отдельная карта полей не строится"
                                                handleTarget in knownMethodSignatures -> "метод найден в разобранном наборе"
                                                else -> "метод не разрешён в разобранном наборе"
                                            }
                                            val sample = "$sourceMethod -> $handleTarget [tag=${argument.tag}; $resolution]"
                                            if (sample !in bootstrapHandleSamples) bootstrapHandleSamples.add(sample)
                                        }
                                    }
                                    val kind = when (argument) {
                                        is org.objectweb.asm.Handle -> "Handle"
                                        is org.objectweb.asm.Type -> "Type"
                                        is org.objectweb.asm.ConstantDynamic -> "ConstantDynamic"
                                        is String -> "String"
                                        is Int -> "Int"
                                        is Long -> "Long"
                                        is Float -> "Float"
                                        is Double -> "Double"
                                        else -> argument?.javaClass?.simpleName ?: "null"
                                    }
                                    bootstrapArgumentKindCounts[kind] = (bootstrapArgumentKindCounts[kind] ?: 0) + 1
                                    val samples = bootstrapArgumentSamples.getOrPut(kind) { mutableListOf() }
                                    if (samples.size < 6) {
                                        val description = when (argument) {
                                            is org.objectweb.asm.Handle -> "${argument.owner.replace('/', '.') }.${argument.name}${argument.desc} (tag=${argument.tag})"
                                            is org.objectweb.asm.Type -> argument.descriptor
                                            is org.objectweb.asm.ConstantDynamic -> "${argument.name}:${argument.descriptor}; bootstrap=${argument.bootstrapMethod.owner.replace('/', '.') }.${argument.bootstrapMethod.name}; args=${argument.bootstrapMethodArgumentCount}"
                                            is String -> argument.take(100)
                                            else -> argument.toString()
                                        }
                                        if (description !in samples) samples.add(description)
                                    }
                                }
                                if (dynamicLinkageFindings.size < 240) {
                                    val handleArgs = instruction.bsmArgs
                                        .filterIsInstance<org.objectweb.asm.Handle>()
                                        .map { handle -> "${handle.owner.replace('/', '.') }.${handle.name}${handle.desc}" }
                                    val typeArgs = instruction.bsmArgs
                                        .filterIsInstance<org.objectweb.asm.Type>()
                                        .map { type -> type.descriptor }
                                    val constantDynamicArgs = instruction.bsmArgs
                                        .filterIsInstance<org.objectweb.asm.ConstantDynamic>()
                                        .map { constant -> "${constant.name}:${constant.descriptor} (bootstrap=${constant.bootstrapMethod.owner.replace('/', '.') }.${constant.bootstrapMethod.name})" }
                                    dynamicLinkageFindings.add(
                                        "$sourceMethod\n" +
                                            "    invokedynamic: ${instruction.name}${instruction.desc}\n" +
                                            "    bootstrap: $bootstrapTarget (tag=${bootstrap.tag})\n" +
                                            "    method-handle arguments: " +
                                            (handleArgs.take(8).joinToString().ifBlank { "нет" }) +
                                            (if (typeArgs.isNotEmpty()) "\n    type arguments: ${typeArgs.take(8).joinToString()}" else "") +
                                            (if (constantDynamicArgs.isNotEmpty()) "\n    ConstantDynamic arguments: ${constantDynamicArgs.take(8).joinToString()}" else "")
                                    )
                                }
                            }
                        }
                        if (calledClasses.isNotEmpty()) classLinks.getOrPut(classDisplay) { linkedSetOf() }.addAll(calledClasses)
                        if (calledMethods.isNotEmpty()) methodLinks[sourceMethod] = calledMethods
                        hits.forEach { (category, targets) ->
                            flaggedMethods.getOrPut(sourceMethod) { linkedSetOf() }.add(category)
                            methodCategoryCounts[category] = (methodCategoryCounts[category] ?: 0) + 1
                            val categorySamples = methodCategorySamples.getOrPut(category) { mutableListOf() }
                            if (categorySamples.size < 20) categorySamples.add(
                                "$classDisplay.${method.name}${method.desc} -> " + targets.distinct().take(4).joinToString()
                            )
                            if (methodFindings.size < 120) methodFindings.add(
                                "[$category] $classDisplay.${method.name}${method.desc}\n" +
                                    "    Вызовы: " + targets.distinct().take(8).joinToString()
                            )
                        }
                    }
                }

                val incomingCalls = linkedMapOf<String, MutableSet<String>>()
                methodLinks.forEach { (caller, targets) ->
                    targets.forEach { target -> incomingCalls.getOrPut(target) { linkedSetOf() }.add(caller) }
                }
                fun confidenceFor(categories: Set<String>): String {
                    return when {
                        categories.any { it == "Подпись / целостность" || it == "Отладчик / среда выполнения" } ->
                            "СРЕДНЯЯ: найден вызов профильного API; назначение нужно подтвердить контекстом"
                        categories.any { it == "Динамическая загрузка" || it == "Рефлексия" || it == "Криптография" || it == "Сеть / телеметрия" } ->
                            "НИЗКАЯ–СРЕДНЯЯ: API может использоваться для обычной функциональности"
                        categories.any { it.contains("invokedynamic") } ->
                            "НИЗКАЯ: динамическое связывание само по себе не доказывает проверку защиты"
                        else -> "НИЗКАЯ: эвристический статический индикатор"
                    }
                }
                val classIncomingLinks = linkedMapOf<String, MutableSet<String>>()
                classLinks.forEach { (from, targets) ->
                    targets.forEach { target -> classIncomingLinks.getOrPut(target) { linkedSetOf() }.add(from) }
                }
                val methodsByClass = parsedClasses.associate { node -> node.name.replace('/', '.') to node.methods.size }
                val flaggedMethodsByClass = flaggedMethods.entries.groupBy { it.key.substringBeforeLast('.', "") }

                val entryPointFindings = mutableListOf<String>()
                val entryPointNames = setOf(
                    "main", "<clinit>", "init", "onInitialize", "onInitializeClient",
                    "initialize", "onCreate", "onStart", "onResume", "onEnable",
                    "onDisable", "register", "registerEvents", "setup"
                )
                parsedClasses.forEach { node ->
                    node.methods.forEach { method ->
                        val annotationText = (method.visibleAnnotations.orEmpty() + method.invisibleAnnotations.orEmpty())
                            .joinToString(" ") { it.desc }
                        val nameMatch = method.name in entryPointNames
                        val annotationMatch = annotationText.contains("EventHandler", true) ||
                            annotationText.contains("Subscribe", true) ||
                            annotationText.contains("Entrypoint", true)
                        if (nameMatch || annotationMatch) {
                            val reasons = mutableListOf<String>()
                            if (nameMatch) reasons.add("имя метода похоже на точку запуска/инициализации")
                            if (annotationMatch) reasons.add("аннотация похожа на регистрацию события")
                            entryPointFindings.add(
                                "${node.name.replace('/', '.') }.${method.name}${method.desc} — ${reasons.joinToString("; ")}"
                            )
                        }
                    }
                }
                val entryPointReport = buildString {
                    appendLine("КАНДИДАТЫ В ТОЧКИ ВХОДА И ИНИЦИАЛИЗАЦИИ")
                    appendLine("Найдено кандидатов: ${entryPointFindings.size}")
                    appendLine("Это эвристический список по именам методов и дескрипторам аннотаций.")
                    appendLine("Кандидат не обязательно вызывается при запуске; обфускация может скрыть реальные точки входа.")
                    appendLine()
                    entryPointFindings.distinct().sorted().take(500).forEach { appendLine("• $it") }
                    if (entryPointFindings.size > 500) appendLine("Показаны первые 500 кандидатов.")
                }
                val extensionCounts = files.groupingBy { it.extension.lowercase().ifBlank { "[без расширения]" } }.eachCount()
                val coverageReport = buildString {
                    appendLine("ПОКРЫТИЕ И ОГРАНИЧЕНИЯ СТАТИЧЕСКОГО АНАЛИЗА")
                    appendLine("Всего файлов в обработанном каталоге: ${files.size}")
                    appendLine("CLASS: ${classFiles.size}; успешно разобрано: ${parsedClasses.size}; ошибки: ${parseErrors.size}")
                    appendLine("DEX: ${dexFiles.size}; инструкции DEX этим анализатором не разбираются.")
                    appendLine("Доля успешно разобранных CLASS: ${if (classFiles.isEmpty()) "нет CLASS" else "${parsedClasses.size * 100 / classFiles.size}%"}")
                    appendLine("Другие типы файлов по расширениям:")
                    extensionCounts.entries.filter { it.key !in setOf("class", "dex") }
                        .sortedByDescending { it.value }.take(30)
                        .forEach { appendLine("  • ${it.key}: ${it.value}") }
                    appendLine()
                    appendLine("Покрытие ограничено JVM CLASS, доступными строками и прямыми ссылками ASM.")
                    appendLine("Не анализируются инструкции DEX, нативный машинный код, сетевое поведение во время выполнения и удалённые компоненты.")
                    appendLine("Отсутствие совпадений не доказывает отсутствие функции или механизма защиты.")
                }
                val classMapReport = buildString {
                    appendLine("КАРТА КЛАССОВ И СТАТИЧЕСКИХ СВЯЗЕЙ")
                    appendLine("Разобрано классов: ${parsedClasses.size}")
                    appendLine("Классов с исходящими прямыми связями: ${classLinks.size}")
                    appendLine("Классов, на которые ссылаются другие классы: ${classIncomingLinks.size}")
                    appendLine("Метрики основаны только на разобранных JVM CLASS и прямых вызовах.")
                    appendLine()
                    parsedClasses.map { it.name.replace('/', '.') }.distinct().sorted().forEach { className ->
                        val outgoing = classLinks[className].orEmpty().sorted()
                        val incoming = classIncomingLinks[className].orEmpty().sorted()
                        val flagged = flaggedMethodsByClass[className].orEmpty()
                        val categories = flagged.flatMap { it.value }.toSortedSet()
                        appendLine("КЛАСС: $className")
                        appendLine("Методов в байткоде: ${methodsByClass[className] ?: 0}")
                        appendLine("Методов с индикаторами: ${flagged.size}")
                        appendLine("Категории: ${categories.joinToString().ifBlank { "нет" }}")
                        appendLine("Прямые исходящие связи: ${outgoing.size}")
                        outgoing.forEach { appendLine("  → $it") }
                        appendLine("Прямые входящие связи: ${incoming.size}")
                        incoming.forEach { appendLine("  ← $it") }
                        if (outgoing.isEmpty() && incoming.isEmpty()) appendLine("Связи не обнаружены в пределах разобранного набора.")
                        appendLine()
                    }
                    appendLine("Отсутствие отображённых связей не означает, что класс изолирован во время выполнения.")
                    appendLine("Граф не охватывает гарантированно рефлексию, JNI, вызовы из DEX и внешних библиотек.")
                }
                val methodMapReport = buildString {
                    appendLine("КАРТА МЕТОДОВ С ИНДИКАТОРАМИ")
                    appendLine("Всего методов с индикаторами: ${flaggedMethods.size}")
                    appendLine("Связи — только прямые разрешённые ссылки JVM CLASS.")
                    appendLine()
                    appendLine("СВОДКА ПО КАТЕГОРИЯМ")
                    methodCategoryCounts.entries.sortedByDescending { it.value }.forEach { (category, count) ->
                        appendLine("• $category: $count методов")
                    }
                    val packageSummary = flaggedMethods.keys.groupingBy { method ->
                        method.substringBeforeLast('.', "").substringBeforeLast('.', "<без пакета>")
                    }.eachCount().toList().sortedByDescending { it.second }
                    appendLine()
                    appendLine("ПАКЕТЫ С НАХОДКАМИ")
                    appendLine("Пакетов с отмеченными методами: ${packageSummary.size}")
                    packageSummary.take(100).forEach { (pkg, count) ->
                        appendLine("• $pkg — методов с индикаторами: $count")
                    }
                    appendLine()
                    appendLine("МЕТОДЫ С НАИБОЛЬШИМ ЧИСЛОМ ВХОДЯЩИХ СВЯЗЕЙ")
                    val mostCalled = flaggedMethods.keys.map { target ->
                        target to incomingCalls[target].orEmpty().size
                    }.sortedByDescending { it.second }.take(30)
                    if (mostCalled.isEmpty()) appendLine("Нет методов с индикаторами.")
                    mostCalled.forEach { (target, count) ->
                        appendLine("• $target — прямых вызывающих: $count")
                    }
                    appendLine()
                    flaggedMethods.entries.sortedBy { it.key }.forEach { (target, categories) ->
                        val callers = incomingCalls[target].orEmpty().sorted()
                        val outgoing = methodLinks[target].orEmpty().size
                        val owner = target.substringBeforeLast('.', "")
                        val relatedClasses = linkedSetOf<String>()
                        if (owner.isNotBlank()) {
                            classLinks[owner]?.let { relatedClasses.addAll(it) }
                            classLinks.forEach { (from, targets) ->
                                if (owner in targets) relatedClasses.add(from)
                            }
                        }
                        appendLine("МЕТОД: $target")
                        appendLine("КАТЕГОРИИ: ${categories.joinToString()}")
                        appendLine("ДОСТОВЕРНОСТЬ: ${confidenceFor(categories)}")
                        appendLine("ПРЯМЫЕ ВЫЗЫВАЮЩИЕ: ${callers.size}")
                        appendLine("РАЗРЕШЁННЫЕ ИСХОДЯЩИЕ ВЫЗОВЫ: $outgoing")
                        if (callers.isEmpty()) appendLine("  Не найдены среди разрешённых внутренних ссылок.")
                        else callers.forEach { appendLine("  ← $it") }
                        appendLine("СВЯЗАННЫЕ КЛАССЫ ПО ПРЯМЫМ ВЫЗОВАМ: ${relatedClasses.size}")
                        relatedClasses.sorted().forEach { appendLine("  • $it") }
                        appendLine()
                    }
                    appendLine("Ограничение: отсутствие вызывающего в графе не означает, что метод недостижим.")
                    appendLine("Рефлексия, JNI, reflection, внешние библиотеки и динамическая загрузка могут не отражаться в графе.")
                }
                val report = buildString {
                    appendLine("АНАЛИЗ ЗАЩИТЫ BEBEBE X 5.5.0")
                    appendLine()
                    appendLine("Всего файлов: ${files.size}")
                    appendLine("Файлов кода CLASS/DEX: ${classFiles.size + dexFiles.size}")
                    appendLine("CLASS: ${classFiles.size}")
                    appendLine("DEX: ${dexFiles.size}")
                    appendLine("Успешно разобрано CLASS: ${parsedClasses.size}")
                    appendLine("Ошибок разбора CLASS: ${parseErrors.size}")
                    appendLine()
                    appendLine("ИНДИКАТОРЫ (эвристические совпадения по сырым строкам CLASS):")
                    indicators.forEach { (name, count) ->
                        appendLine("$name: $count файлов")
                        samples[name]?.forEach { appendLine("  • $it") }
                    }
                    appendLine("Примечание: это поиск текстовых фрагментов в constant pool, а не подсчёт инструкций вызова.")
                    appendLine()
                    appendLine("МЕТОДЫ С РЕЛЕВАНТНЫМИ ВЫЗОВАМИ (ASM)")
                    if (methodCategoryCounts.isEmpty()) appendLine("Совпадений по инструкциям вызова не найдено.")
                    methodCategoryCounts.forEach { (category, count) ->
                        appendLine("$category: $count методов")
                        methodCategorySamples[category]?.forEach { appendLine("  • $it") }
                    }
                    appendLine()
                    appendLine("ПОДРОБНЫЕ НАЙДЕННЫЕ МЕТОДЫ")
                    if (methodFindings.isEmpty()) appendLine("Нет подтверждённых совпадений по вызовам.")
                    methodFindings.forEach { appendLine(it) }
                    appendLine()
                    appendLine("СВЯЗИ МЕЖДУ КЛАССАМИ (по прямым вызовам)")
                    appendLine("Классов с исходящими связями: ${classLinks.size}")
                    classLinks.entries.take(80).forEach { (from, targets) ->
                        appendLine("• $from")
                        targets.take(12).forEach { appendLine("    → $it") }
                    }
                    appendLine()
                    appendLine("ГРАФ ВЫЗОВОВ МЕЖДУ МЕТОДАМИ (только прямые ссылки на CLASS внутри набора)")
                    val methodEdgeCount = methodLinks.values.sumOf { it.size }
                    appendLine("Методов-источников: ${methodLinks.size}")
                    appendLine("Разрешённых прямых связей метод → метод: $methodEdgeCount")
                    appendLine("Внутренних ссылок на отсутствующие/неразобранные сигнатуры: $unresolvedInternalMethodReferences")
                    appendLine("Из них: имя метода не найдено у владельца: $unresolvedMissingMethodName")
                    appendLine("Из них: имя есть, но JVM-дескриптор не совпал: $unresolvedDescriptorMismatch")
                    appendLine("Классы-владельцы в этой выборке присутствуют среди разобранных CLASS; причина может быть в неполном архиве или различии версий/дескрипторов.")
                    if (unresolvedInternalMethodSamples.isNotEmpty()) {
                        appendLine("Примеры неразрешённых внутренних ссылок:")
                        unresolvedInternalMethodSamples.forEach { appendLine("  • $it") }
                    }
                    if (methodLinks.isEmpty()) appendLine("Внутренние прямые вызовы не обнаружены.")
                    appendLine("Связь считается разрешённой только при совпадении владельца, имени и JVM-дескриптора метода.")
                    methodLinks.entries.take(250).forEach { (from, targets) ->
                        appendLine("• $from")
                        targets.take(12).forEach { appendLine("    → $it") }
                    }
                    if (methodLinks.size > 250) appendLine("Показаны первые 250 методов-источников; полный граф ограничен объёмом отчёта.")
                    appendLine()
                    appendLine("ДИНАМИЧЕСКОЕ СВЯЗЫВАНИЕ: BOOTSTRAP И METHOD HANDLE")
                    appendLine("Инструкций invokedynamic: $dynamicLinkageCount")
                    appendLine("Записей с bootstrap-контекстом: ${dynamicLinkageFindings.size}")
                    if (dynamicLinkageFindings.isEmpty()) appendLine("Инструкции invokedynamic не найдены.")
                    dynamicLinkageFindings.forEach { appendLine("• $it") }
                    if (dynamicLinkageCount > dynamicLinkageFindings.size) appendLine("Показаны первые ${dynamicLinkageFindings.size} записей.")
                    appendLine()
                    appendLine("ГРУППИРОВКА BOOTSTRAP-ЦЕЛЕЙ")
                    appendLine("Уникальных bootstrap-целей: ${bootstrapUsageCounts.size}")
                    bootstrapUsageCounts.entries.sortedByDescending { it.value }.take(80).forEach { (target, count) ->
                        val uniqueCallerCount = bootstrapUsageCallers[target]?.size ?: 0
                        appendLine("• $target — вызовов: $count; уникальных вызывающих методов: $uniqueCallerCount")
                        bootstrapUsageSamples[target].orEmpty().forEach { sample -> appendLine("    вызывающий метод: $sample") }
                    }
                    if (bootstrapUsageCounts.size > 80) appendLine("Показаны первые 80 целей по числу вызовов.")
                    appendLine()
                    appendLine("СТАТИСТИКА АРГУМЕНТОВ BOOTSTRAP")
                    val totalBootstrapArguments = bootstrapArgumentKindCounts.values.sum()
                    appendLine("Всего аргументов bootstrap: $totalBootstrapArguments")
                    appendLine("Уникальных типов аргументов: ${bootstrapArgumentKindCounts.size}")
                    bootstrapArgumentKindCounts.entries.sortedByDescending { it.value }.forEach { (kind, count) ->
                        appendLine("• $kind — $count")
                        bootstrapArgumentSamples[kind].orEmpty().forEach { sample -> appendLine("    пример: $sample") }
                    }
                    appendLine("Статистика учитывает аргументы всех инструкций invokedynamic; примеры ограничены шестью на тип.")
                    appendLine()
                    appendLine("ССЫЛКИ METHODHANDLE ИЗ АРГУМЕНТОВ BOOTSTRAP")
                    appendLine("Всего аргументов Handle: $bootstrapHandleCount")
                    appendLine("Разрешённых ссылок на методы внутри набора CLASS: $bootstrapHandleResolvedMethods")
                    appendLine("Неразрешённых ссылок на методы: $bootstrapHandleUnresolvedMethods")
                    appendLine("Ссылок на поля (не входят в разрешение сигнатур методов): $bootstrapHandleFieldReferences")
                    bootstrapHandleSamples.forEach { appendLine("• $it") }
                    if (bootstrapHandleCount > bootstrapHandleSamples.size) {
                        appendLine("Показаны первые ${bootstrapHandleSamples.size} ссылок.")
                    }
                    appendLine("Разрешение выполняется по владельцу, имени и JVM-дескриптору метода; ссылки Handle не считаются обычными инструкциями вызова.")
                    appendLine()
                    appendLine("Группировка отражает статические ссылки в байткоде, а не подтверждённое выполнение.")
                    appendLine("Bootstrap-цели и method-handle аргументы — статические ссылки; это не доказывает фактическое выполнение.")
                    appendLine()
                    appendLine("КТО ВЫЗЫВАЕТ МЕТОДЫ С ИНДИКАТОРАМИ")
                    appendLine("Методов с релевантными вызовами: ${flaggedMethods.size}")
                    var callerRows = 0
                    flaggedMethods.entries.forEach { (target, categories) ->
                        if (callerRows >= 100) return@forEach
                        val callers = incomingCalls[target].orEmpty()
                        appendLine("• [${categories.joinToString()}] $target")
                        if (callers.isEmpty()) appendLine("    Внутренние прямые вызывающие методы не найдены.")
                        else callers.take(6).forEach { appendLine("    ← $it") }
                        callerRows++
                    }
                    if (flaggedMethods.size > 100) appendLine("Показаны первые 100 методов с индикаторами.")
                    appendLine()
                    appendLine("ОЦЕНКА ДОСТОВЕРНОСТИ НАХОДОК")
                    appendLine("Высокая: только после подтверждения полного контекста и логики результата; один API-вызов этого не доказывает.")
                    appendLine("Средняя: найден профильный API проверки подписи/отладки, но назначение и ветвление требуют проверки.")
                    appendLine("Низкая–средняя: динамическая загрузка, криптография, рефлексия и сеть могут относиться к обычным функциям.")
                    appendLine("Низкая: invokedynamic, общие системные свойства и отдельный MessageDigest без анализа результата.")
                    appendLine("Индивидуальные оценки по каждому методу приведены в protection_method_map.txt.")
                    appendLine("Оценка описывает силу статического признака, а не вероятность вредоносности или факт срабатывания.")
                    appendLine()
                    appendLine("ОГРАНИЧЕНИЯ")
                    appendLine("Это статический анализ инструкций JVM CLASS через ASM и эвристический поиск строк.")
                    appendLine("DEX-файлы подсчитываются, но их инструкции этим проходом не разбираются.")
                    appendLine("Совпадения показывают вызовы API, а не доказывают назначение или выполнение проверки.")
                    appendLine("Строковый поиск может давать ложные совпадения; reflection, JNI и динамические переходы могут скрывать связи.")
                    appendLine("Показаны сигнатуры методов и прямые ссылки между классами; исходный код методов не исполняется.")
                    if (parseErrors.isNotEmpty()) {
                        appendLine()
                        appendLine("ПРИМЕРЫ ОШИБОК РАЗБОРА")
                        parseErrors.forEach { appendLine("• $it") }
                    }
                    appendLine()
                    appendLine("Найденные индикаторы не блокируют распаковку, декомпиляцию, ASM-анализ или экспорт.")
                    appendLine("Анализатор не изменяет APK/JAR и не отключает проверки внутри исследуемого приложения.")
                    appendLine("Лицензирование, авторизация и проверки целостности не изменялись.")
                }
                val apiMapReport = buildString {
                    appendLine("КАРТА ВЫЗОВОВ API ПО СЕМЕЙСТВАМ")
                    appendLine("Подсчёт основан на инструкциях вызова в разобранных JVM CLASS.")
                    appendLine()
                    apiFamilyCounts.entries.sortedByDescending { it.value }.forEach { (family, count) ->
                        appendLine("$family: $count инструкций")
                        apiFamilySamples[family].orEmpty().forEach { appendLine("  • $it") }
                        if (count > apiFamilySamples[family].orEmpty().size) appendLine("  … список примеров ограничен первыми 100")
                        appendLine()
                    }
                    appendLine("StringConcatFactory — стандартная конкатенация строк JVM, сама по себе не доказывает декодирование или обфускацию.")
                    appendLine("LambdaMetafactory — стандартная реализация lambda-выражений.")
                    appendLine("Прочие bootstrap-цели требуют контекстного анализа; их наличие не доказывает скрытое выполнение.")
                    appendLine("Счётчики отражают статические инструкции, а не фактическое выполнение.")
                    appendLine("DEX, JNI, reflection-переходы и внешние библиотеки могут быть покрыты не полностью.")
                }
                File(root, "protection_analysis_report.txt").writeText(report)
                File(root, "protection_method_map.txt").writeText(methodMapReport)
                File(root, "protection_class_map.txt").writeText(classMapReport)
                File(root, "protection_api_map.txt").writeText(apiMapReport)
                File(root, "protection_entry_points.txt").writeText(entryPointReport)
                File(root, "protection_coverage_report.txt").writeText(coverageReport)
                setStatus("Глубокий анализ защиты завершён")
                showResult(report + "\n\nОтчёты сохранены: protection_analysis_report.txt, protection_method_map.txt, protection_class_map.txt, protection_api_map.txt, protection_entry_points.txt и protection_coverage_report.txt")
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Exception) {
                setStatus("Ошибка анализа защиты")
                showResult("Не удалось выполнить анализ защиты: " + e.message)
            }
        }.start()
    }

    private fun createRecoveredProject() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери и обработай APK, JAR или ZIP.")
            return
        }

        Thread {
            try {
                setStatus("Создание Gradle-проекта…")
                val project = File(root, "recovered_project")
                if (project.exists()) {
                    check(project.deleteRecursively()) { "Не удалось очистить старый проект" }
                }
                val app = File(project, "app")
                val javaRoot = File(app, "src/main/java")
                val libs = File(app, "libs")
                val assets = File(app, "src/main/assets")
                check(javaRoot.mkdirs() || javaRoot.isDirectory)
                check(libs.mkdirs() || libs.isDirectory)
                check(assets.mkdirs() || assets.isDirectory)

                val best = File(root, "decompiled_best")
                val cfr = File(root, "decompiled")
                val source = if (best.exists() && best.walkTopDown().any {
                        it.isFile && it.extension.equals("java", true)
                    }) best else cfr
                var javaCopied = 0
                source.walkTopDown().filter {
                    it.isFile && it.extension.equals("java", true)
                }.forEach { file ->
                    val target = File(javaRoot, file.relativeTo(source).path)
                    check(target.canonicalPath.startsWith(javaRoot.canonicalPath + File.separator)) {
                        "Недопустимый путь исходника"
                    }
                    target.parentFile?.mkdirs()
                    file.copyTo(target, overwrite = true)
                    javaCopied++
                }

                val jarFiles = root.walkTopDown().filter {
                    it.isFile && it.extension.equals("jar", true) &&
                        !it.absolutePath.startsWith(project.absolutePath + File.separator)
                }.toList()
                jarFiles.forEach { jar ->
                    val target = File(libs, jar.name)
                    if (!target.exists()) jar.copyTo(target)
                }

                val extractedAssets = File(root, "assets")
                var assetCount = 0
                if (extractedAssets.isDirectory) {
                    extractedAssets.walkTopDown().filter { it.isFile }.forEach { file ->
                        val target = File(assets, file.relativeTo(extractedAssets).path)
                        target.parentFile?.mkdirs()
                        file.copyTo(target, overwrite = true)
                        assetCount++
                    }
                }

                File(project, "settings.gradle").writeText("""
                    pluginManagement {
                        repositories { google(); mavenCentral(); gradlePluginPortal() }
                    }
                    dependencyResolutionManagement {
                        repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                        repositories { google(); mavenCentral() }
                    }
                    rootProject.name = "RecoveredProject"
                    include(":app")
                """.trimIndent())

                File(project, "build.gradle").writeText("""
                    plugins {
                        id 'com.android.application' version '8.7.3' apply false
                    }
                """.trimIndent())

                File(app, "build.gradle").writeText("""
                    plugins { id 'com.android.application' }

                    android {
                        namespace 'recovered.project'
                        compileSdk 35
                        defaultConfig {
                            applicationId 'recovered.project'
                            minSdk 26
                            targetSdk 28
                            versionCode 1
                            versionName '1.0-recovered'
                        }
                        compileOptions {
                            sourceCompatibility JavaVersion.VERSION_17
                            targetCompatibility JavaVersion.VERSION_17
                        }
                    }

                    dependencies {
                        implementation fileTree(dir: 'libs', include: ['*.jar'])
                    }
                """.trimIndent())

                File(app, "src/main/AndroidManifest.xml").writeText("""
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android">
                        <application
                            android:label="Recovered project"
                            android:allowBackup="false"
                            android:supportsRtl="true">
                        </application>
                    </manifest>
                """.trimIndent())

                val payload = File(project, "recovered_payload")
                listOf("res", "lib", "META-INF").forEach { name ->
                    val from = File(root, name)
                    if (from.isDirectory) {
                        from.walkTopDown().filter { it.isFile }.forEach { file ->
                            val target = File(File(payload, name), file.relativeTo(from).path)
                            target.parentFile?.mkdirs()
                            file.copyTo(target, overwrite = true)
                        }
                    }
                }

                File(project, "README_RECOVERY.md").writeText("""
                    # Recovered project

                    Generated from the selected archive by BEBEBE X.

                    Java source files copied: $javaCopied
                    JAR dependencies copied to app/libs: ${jarFiles.size}
                    Raw assets copied: $assetCount

                    ## Build
                    Requires JDK 17, Android SDK 35 and Gradle 8.9 or newer.
                    Run: gradle assembleDebug

                    ## Limitations
                    This is a reconstruction scaffold, not a guaranteed original project.
                    Decompiled Java may be incomplete or incorrect. Original APK binary
                    resources are preserved in recovered_payload/res and are not converted
                    into editable Android XML resources. The original manifest, signing
                    configuration, exact dependencies and launcher activity cannot always
                    be recovered from an APK/JAR alone. Resolve compiler errors and missing
                    dependencies before expecting equivalent runtime behavior.
                """.trimIndent())

                val workflow = File(project, ".github/workflows/build-recovered.yml")
                workflow.parentFile?.mkdirs()
                workflow.writeText("""
                    name: Build recovered Android project

                    on:
                      workflow_dispatch:
                      push:
                        branches: [ main ]

                    jobs:
                      build:
                        runs-on: ubuntu-latest
                        steps:
                          - uses: actions/checkout@v4
                          - uses: actions/setup-java@v5
                            with:
                              distribution: temurin
                              java-version: '17'
                          - uses: android-actions/setup-android@v4
                          - name: Install Android SDK
                            run: sdkmanager --install "platforms;android-35" "build-tools;35.0.0"
                          - uses: gradle/actions/setup-gradle@v4
                            with:
                              gradle-version: '8.9'
                          - name: Compile recovered project
                            run: gradle assembleDebug --stacktrace
                          - uses: actions/upload-artifact@v4
                            if: always()
                            with:
                              name: recovered-build-results
                              path: |
                                app/build/outputs/apk/**
                                app/build/reports/**
                              if-no-files-found: warn
                """.trimIndent())

                val report = """
                    GRADLE PROJECT GENERATED

                    Project folder: recovered_project/
                    Java source files copied: $javaCopied
                    JAR dependencies copied: ${jarFiles.size}
                    Assets copied: $assetCount

                    A real Gradle build requires JDK 17 and Android SDK 35.
                    The project is a scaffold; compile errors and missing resources
                    may remain. Original binary APK resources are preserved, not decoded.
                """.trimIndent()
                File(root, "recovery_report.txt").writeText(report)
                finishProgress("Gradle-проект создан")
                showResult(report + "\n\nПроект включён в следующий экспорт ZIP.")
                setStatus("Gradle-проект создан")
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Exception) {
                setStatus("Ошибка восстановления проекта")
                showResult("Не удалось создать Gradle-проект: " + e.message)
            }
        }.start()
    }

    private fun analyzeModuleCategories() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери архив через «Выбрать APK / JAR / ZIP» и дождись обработки.")
            return
        }

        Thread {
            try {
                setStatus("Поиск каталогов JSON и сопоставление Java…")

                data class CatalogItem(
                    val name: String,
                    val category: String,
                    val description: String,
                    val premium: Boolean,
                    val hidden: Boolean,
                    val source: String
                )

                data class Evidence(
                    val pathMatches: MutableList<String> = mutableListOf(),
                    val textMatches: MutableList<String> = mutableListOf()
                )

                val catalogItems = linkedMapOf<String, CatalogItem>()
                val jsonFiles = root.walkTopDown()
                    .filter { it.isFile && it.extension.equals("json", true) }
                    .take(10000)
                    .toList()
                var jsonScanned = 0
                var jsonOversized = 0
                var jsonErrors = 0

                fun collectCatalogEntries(value: Any?, source: String, depth: Int) {
                    if (depth > 24) return
                    when (value) {
                        is JSONObject -> {
                            val name = value.optString("name", "").trim()
                            val category = value.optString("category", "").trim()
                            if (name.isNotBlank() && category.isNotBlank() &&
                                name.length <= 160 && category.length <= 100
                            ) {
                                val item = CatalogItem(
                                    name,
                                    category,
                                    value.optString("description", "").trim(),
                                    value.optBoolean("premium", false),
                                    value.optBoolean("hidden", false),
                                    source
                                )
                                val key = category.lowercase() + "|" + name.lowercase()
                                if (!catalogItems.containsKey(key)) catalogItems[key] = item
                            }
                            val keys = value.keys()
                            while (keys.hasNext()) {
                                val key = keys.next()
                                collectCatalogEntries(value.opt(key), source, depth + 1)
                            }
                        }
                        is JSONArray -> {
                            for (i in 0 until value.length()) {
                                collectCatalogEntries(value.opt(i), source, depth + 1)
                            }
                        }
                    }
                }

                jsonFiles.forEach { file ->
                    try {
                        if (file.length() > 5L * 1024L * 1024L) {
                            jsonOversized++
                        } else {
                            val source = file.relativeTo(root).path.replace('\\', '/')
                            val jsonText = file.readText()
                            val parsed: Any = if (jsonText.trimStart().startsWith("[")) {
                                JSONArray(jsonText)
                            } else if (jsonText.trimStart().startsWith("{")) {
                                JSONObject(jsonText)
                            } else {
                                throw IllegalArgumentException("JSON root is not an object or array")
                            }
                            collectCatalogEntries(parsed, source, 0)
                            jsonScanned++
                        }
                    } catch (_: Exception) {
                        jsonErrors++
                    }
                }

                val sourceDirs = listOf(
                    File(root, "decompiled"),
                    File(root, "decompiled_vineflower"),
                    File(root, "decompiled_procyon")
                ).filter { it.isDirectory }
                val javaFiles = sourceDirs.flatMap { dir ->
                    dir.walkTopDown().filter { it.isFile && it.extension.equals("java", true) }.toList()
                }.distinctBy { it.absolutePath }.take(20000)

                val evidenceByKey = catalogItems.keys.associateWith { Evidence() }
                val itemMatchers = catalogItems.map { entry ->
                    Triple(
                        entry.key,
                        entry.value.name.lowercase(),
                        entry.value.name.lowercase().replace(Regex("[^a-z0-9]"), "")
                    )
                }
                val categories = linkedMapOf(
                    "Combat" to listOf("combat", "killaura", "aimassist", "autoclick", "triggerbot", "velocity", "reach", "critical", "autototem", "antiknockback"),
                    "Misc" to listOf("misc", "middleclick", "spammer", "macro", "autoreconnect", "chat", "friend", "waypoint"),
                    "Movement" to listOf("movement", "speed", "flight", "fly", "sprint", "step", "jesus", "strafe", "noslow", "longjump"),
                    "Player" to listOf("player", "inventory", "scaffold", "autoeat", "fastplace", "nofall", "blink"),
                    "Render" to listOf("render", "esp", "hud", "nametag", "tracers", "chams", "shader", "overlay", "fullbright"),
                    "World" to listOf("world", "timer", "weather", "xray", "block", "chunk", "nuker", "scanhud"),
                    "Exploit" to listOf("exploit", "packet", "crash", "desync", "bypass", "disabler"),
                    "Utility" to listOf("utility", "config", "module", "command", "setting", "toggle")
                )
                val hits = linkedMapOf<String, MutableList<String>>()
                categories.keys.forEach { hits[it] = mutableListOf() }
                var scanned = 0
                var oversized = 0
                var unreadable = 0

                javaFiles.forEach { file ->
                    val sourceRoot = sourceDirs.firstOrNull {
                        file.absolutePath.startsWith(it.absolutePath + File.separator)
                    }
                    val relative = sourceRoot?.let {
                        file.relativeTo(it).path.replace('\\', '/')
                    } ?: file.name
                    val pathText = relative.lowercase()
                    val text = try {
                        if (file.length() > 2L * 1024L * 1024L) {
                            oversized++
                            ""
                        } else file.readText().take(2 * 1024 * 1024).lowercase()
                    } catch (_: Exception) {
                        unreadable++
                        ""
                    }

                    if (text.isNotEmpty()) {
                        val compactPath = pathText.replace(Regex("[^a-z0-9]"), "")
                        itemMatchers.forEach { matcher ->
                            val key = matcher.first
                            val readableName = matcher.second
                            val compactName = matcher.third
                            val evidence = evidenceByKey[key]!!
                            if (compactName.length >= 5 && compactPath.contains(compactName)) {
                                if (evidence.pathMatches.size < 5 && relative !in evidence.pathMatches) {
                                    evidence.pathMatches.add(relative)
                                }
                            } else if (readableName.length >= 4 && text.contains(readableName)) {
                                if (evidence.textMatches.size < 5 && relative !in evidence.textMatches) {
                                    evidence.textMatches.add(relative)
                                }
                            }
                        }
                    }

                    categories.forEach { (category, words) ->
                        val matched = words.filter { word ->
                            val pattern = Regex("(?<![a-z0-9])" + Regex.escape(word) + "(?![a-z0-9])")
                            pattern.containsMatchIn(pathText) || pattern.containsMatchIn(text)
                        }
                        if (matched.isNotEmpty()) {
                            val line = relative + "  [" + matched.take(4).joinToString() + "]"
                            val bucket = hits[category]!!
                            if (bucket.size < 250 && line !in bucket) bucket.add(line)
                        }
                    }
                    scanned++
                }

                val catalogByCategory = catalogItems.values.groupBy { it.category }
                    .toSortedMap(String.CASE_INSENSITIVE_ORDER)
                val matchedByPath = evidenceByKey.values.count { it.pathMatches.isNotEmpty() }
                val matchedByTextOnly = evidenceByKey.values.count {
                    it.pathMatches.isEmpty() && it.textMatches.isNotEmpty()
                }
                val noEvidence = evidenceByKey.size - matchedByPath - matchedByTextOnly
                val premiumCount = catalogItems.values.count { it.premium }
                val hiddenCount = catalogItems.values.count { it.hidden }
                val noDescriptionCount = catalogItems.values.count { it.description.isBlank() }
                val duplicateNames = catalogItems.values.groupBy { it.name.lowercase() }
                    .filterValues { it.size > 1 }

                fun csv(value: String): String =
                    "\"" + value.replace("\"", "\"\"").replace("\r", " ").replace("\n", " ") + "\""

                fun htmlEscape(value: String): String = value
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                    .replace("\"", "&quot;")
                    .replace("'", "&#39;")

                val htmlRows = catalogItems.map { (key, item) ->
                    val evidence = evidenceByKey[key]!!
                    val status = when {
                        evidence.pathMatches.isNotEmpty() -> "Совпадение в пути"
                        evidence.textMatches.isNotEmpty() -> "Упоминание в тексте"
                        else -> "Нет статического совпадения"
                    }
                    val paths = (evidence.pathMatches + evidence.textMatches).distinct()
                    val flags = listOfNotNull(
                        if (item.premium) "premium" else null,
                        if (item.hidden) "hidden" else null
                    ).joinToString(", ").ifBlank { "обычная запись" }
                    """<tr data-category="${htmlEscape(item.category.lowercase())}" data-status="${htmlEscape(status)}">
<td>${htmlEscape(item.category)}</td><td><strong>${htmlEscape(item.name)}</strong><br><small>${htmlEscape(flags)}</small></td>
<td>${htmlEscape(item.description)}</td><td>${htmlEscape(status)}<br><small>${paths.joinToString("<br>") { htmlEscape(it) }}</small></td>
<td>${htmlEscape(item.source)}</td></tr>"""
                }.joinToString("\n")

                val htmlReport = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Каталог модулей — BEBEBE X</title>
<style>
:root{color-scheme:light dark}body{font:15px system-ui,sans-serif;margin:0;padding:20px;line-height:1.45}
header{max-width:1200px;margin:auto}h1{font-size:24px}.stats{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.stat{border:1px solid #8886;border-radius:12px;padding:12px;min-width:120px}.stat b{display:block;font-size:24px}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}input,select{font:inherit;padding:10px;border:1px solid #8888;border-radius:8px}
input{flex:1;min-width:180px} .table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:850px}
th,td{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #8885}th{position:sticky;top:0;background:Canvas}
small{opacity:.75}footer{margin-top:20px;opacity:.8}
</style></head><body><header>
<h1>Каталог модулей — статическая инвентаризация</h1>
<p>Данные извлечены из JSON и сопоставлены только по имени с доступными Java-путями и текстом. Это не подтверждает наличие или работоспособность реализации.</p>
<div class="stats">
<div class="stat"><b>${catalogItems.size}</b>записей каталога</div>
<div class="stat"><b>${matchedByPath}</b>совпадений в путях</div>
<div class="stat"><b>${matchedByTextOnly}</b>текстовых упоминаний</div>
<div class="stat"><b>${noEvidence}</b>без совпадений</div>
</div>
<div class="controls">
<input id="q" type="search" placeholder="Поиск по названию, описанию или файлу…">
<select id="cat"><option value="">Все категории</option>${catalogByCategory.keys.joinToString("") { "<option value=\"${htmlEscape(it.lowercase())}\">${htmlEscape(it)}</option>" }}</select>
<select id="status"><option value="">Все статусы</option><option>Совпадение в пути</option><option>Упоминание в тексте</option><option>Нет статического совпадения</option></select>
</div>
<p id="count"></p><div class="table-wrap"><table><thead><tr><th>Категория</th><th>Модуль</th><th>Описание из каталога</th><th>Статическое сопоставление</th><th>JSON-источник</th></tr></thead>
<tbody id="rows">${htmlRows}</tbody></table></div>
<footer>Ограничения: обфускация, динамическая регистрация и отличающиеся имена могут скрывать связи. Отсутствие совпадений не доказывает отсутствие функции.</footer>
</header><script>
const q=document.getElementById('q'),cat=document.getElementById('cat'),status=document.getElementById('status'),rows=[...document.querySelectorAll('#rows tr')],count=document.getElementById('count');
function apply(){let n=0;for(const r of rows){const ok=(!cat.value||r.dataset.category===cat.value)&&(!status.value||r.dataset.status===status.value)&&(!q.value||r.innerText.toLowerCase().includes(q.value.toLowerCase()));r.hidden=!ok;if(ok)n++;}count.textContent='Показано: '+n+' из '+rows.length;}
[q,cat,status].forEach(x=>x.addEventListener('input',apply));apply();
</script></body></html>"""
                File(root, "module_inventory.html").writeText(htmlReport)

                val csvFile = File(root, "module_inventory.csv")
                csvFile.bufferedWriter().use { writer ->
                    writer.appendLine("category,name,premium,hidden,description,catalog_source,evidence_status,evidence_files")
                    catalogItems.forEach { (key, item) ->
                        val evidence = evidenceByKey[key]!!
                        val statusText = when {
                            evidence.pathMatches.isNotEmpty() -> "path_name_match"
                            evidence.textMatches.isNotEmpty() -> "java_text_mention"
                            else -> "no_static_match"
                        }
                        val paths = (evidence.pathMatches + evidence.textMatches).distinct().joinToString("; ")
                        writer.appendLine(
                            listOf(
                                item.category,
                                item.name,
                                item.premium.toString(),
                                item.hidden.toString(),
                                item.description,
                                item.source,
                                statusText,
                                paths
                            ).joinToString(",") { csv(it) }
                        )
                    }
                }

                val report = buildString {
                    appendLine("ПОИСК КАТЕГОРИЙ МОДУЛЕЙ — СТАТИЧЕСКИЙ ОТЧЁТ")
                    appendLine()
                    appendLine("=== СТРУКТУРНЫЕ КАТАЛОГИ JSON ===")
                    appendLine("Просмотрено JSON-файлов: " + jsonScanned)
                    appendLine("Пропущено крупных JSON-файлов: " + jsonOversized)
                    appendLine("Файлов с ошибкой чтения/JSON: " + jsonErrors)
                    appendLine("Найдено уникальных записей name + category: " + catalogItems.size)
                    appendLine("Записи JSON показывают метаданные каталога, но не подтверждают наличие реализации в байткоде.")
                    appendLine("Premium-записей: " + premiumCount + "; hidden-записей: " + hiddenCount)
                    appendLine("Записей без описания: " + noDescriptionCount)
                    appendLine("Повторяющихся имён в разных категориях: " + duplicateNames.size)
                    duplicateNames.forEach { (name, entries) ->
                        appendLine("  Дубликат имени '" + name + "': " + entries.joinToString { it.category })
                    }
                    if (catalogByCategory.isEmpty()) {
                        appendLine("Структурные записи с полями name и category не найдены.")
                    } else {
                        catalogByCategory.forEach { (category, entries) ->
                            appendLine()
                            appendLine("--- " + category + " (" + entries.size + ") ---")
                            entries.forEach { item ->
                                val key = item.category.lowercase() + "|" + item.name.lowercase()
                                val evidence = evidenceByKey[key]!!
                                val statusText = when {
                                    evidence.pathMatches.isNotEmpty() -> "Найдено имя в пути"
                                    evidence.textMatches.isNotEmpty() -> "Найдено упоминание в Java"
                                    else -> "Связь с Java не найдена"
                                }
                                val flags = mutableListOf<String>()
                                if (item.premium) flags.add("premium")
                                if (item.hidden) flags.add("hidden")
                                appendLine("• " + item.name + " [" + flags.joinToString().ifBlank { "обычная запись" } + "]")
                                if (item.description.isNotBlank()) appendLine("  " + item.description.take(400))
                                appendLine("  Сопоставление: " + statusText)
                                evidence.pathMatches.forEach { appendLine("    Путь: " + it) }
                                evidence.textMatches.forEach { appendLine("    Упоминание: " + it) }
                                appendLine("  Источник каталога: " + item.source)
                            }
                        }
                    }
                    appendLine()
                    appendLine("=== СВОДКА СОПОСТАВЛЕНИЯ ===")
                    appendLine("Имя модуля найдено в пути Java-файла: " + matchedByPath)
                    appendLine("Имя упоминается только в тексте Java: " + matchedByTextOnly)
                    appendLine("Статических совпадений не найдено: " + noEvidence)
                    appendLine("Совпадение имени — только признак связи, не доказательство работающей реализации.")
                    appendLine("Обфускация, динамическая регистрация и отличающиеся имена могут давать ложноотрицательные результаты.")
                    appendLine()
                    appendLine("=== ЭВРИСТИЧЕСКИЙ ПОИСК ПО JAVA ===")
                    appendLine("Просмотрено Java-файлов: " + scanned)
                    appendLine("Пропущено крупных файлов: " + oversized)
                    appendLine("Файлов с ошибкой чтения: " + unreadable)
                    appendLine("Совпадения — подсказки по именам и тексту, а не доказательство наличия модуля.")
                    categories.keys.forEach { category ->
                        appendLine()
                        appendLine("=== " + category + " (" + hits[category]!!.size + ") ===")
                        if (hits[category]!!.isEmpty()) appendLine("Совпадений не найдено.")
                        else hits[category]!!.forEach { appendLine(it) }
                    }
                    appendLine()
                    appendLine("Дополнительные файлы: module_inventory.csv и module_inventory.html")
                    appendLine("CSV предназначен для таблиц; HTML содержит поиск и фильтры по каталогу и статусу совпадений.")
                }
                File(root, "module_categories_report.txt").writeText(report)
                finishProgress("Поиск категорий завершён")
                setStatus("Отчёт, сопоставление и CSV созданы")
                showResult(
                    report + "\n\nФайлы: module_categories_report.txt, module_inventory.csv и module_inventory.html. Все попадут в общий ZIP-экспорт."
                )
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Exception) {
                setStatus("Ошибка поиска категорий")
                showResult("Не удалось выполнить поиск категорий: " + e.message)
            }
        }.start()
    }

    private fun processResourceArchive(uri: Uri) {
        Thread {
            val destination = File(filesDir, "bebebe_resource_export")
            val archiveCopy = File(cacheDir, "bebebe_resources_${System.currentTimeMillis()}.zip")
            try {
                setStatus("Поиск обычных ресурсов архива…")
                if (destination.exists()) {
                    check(destination.deleteRecursively()) { "Не удалось очистить старую папку ресурсов" }
                }
                check(destination.mkdirs() || destination.isDirectory)

                val raw = contentResolver.openInputStream(uri)
                    ?: error("Не удалось открыть выбранный архив")
                raw.use { input ->
                    FileOutputStream(archiveCopy).use { output -> input.copyTo(output) }
                }
                require(archiveCopy.length() >= 22L) { "Файл не похож на JAR/ZIP/APK" }

                val allowedExtensions = setOf(
                    "png", "jpg", "jpeg", "webp", "gif", "bmp", "svg",
                    "xml", "json", "properties", "yml", "yaml", "toml",
                    "txt", "cfg", "ini", "lang", "mcmeta",
                    "ttf", "otf", "woff", "woff2",
                    "ogg", "wav", "mp3"
                )
                var extracted = 0
                var skipped = 0
                var totalBytes = 0L
                var totalEntries = 0
                ZipFile(archiveCopy).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        totalEntries++
                        require(totalEntries <= 20000) { "Слишком много записей в архиве (лимит 20 000)" }
                        if (entry.isDirectory) continue
                        val safe = safePath(entry.name)
                        val extension = safe?.substringAfterLast('/', safe)?.substringAfterLast('.', "")?.lowercase().orEmpty()
                        if (safe == null || extension !in allowedExtensions) {
                            skipped++
                            continue
                        }
                        val output = File(destination, safe)
                        check(output.canonicalPath.startsWith(destination.canonicalPath + File.separator)) {
                            "Недопустимый путь в архиве"
                        }
                        check(output.parentFile?.let { it.mkdirs() || it.isDirectory } ?: false)
                        zip.getInputStream(entry).use { input ->
                            FileOutputStream(output).use { stream ->
                                val buffer = ByteArray(8192)
                                while (true) {
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    totalBytes += n
                                    require(totalBytes <= MAX_BYTES) { "Превышен лимит извлечения 512 МБ" }
                                    stream.write(buffer, 0, n)
                                }
                            }
                        }
                        extracted++
                    }
                }
                require(extracted > 0) { "Не найдено поддерживаемых файлов ресурсов (изображений, JSON, XML, конфигов, шрифтов или аудио)." }
                val report = """
                    ИЗВЛЕЧЕНИЕ РЕСУРСОВ ЗАВЕРШЕНО

                    Источник: ${queryName(uri)}
                    Извлечено файлов данных: $extracted
                    Пропущено записей (включая исполняемый код): $skipped
                    Объём: ${totalBytes / 1024} КБ

                    В ZIP попадут только выбранные типы обычных ресурсов.
                    CLASS, DEX, JAR, APK, нативные библиотеки и другие исполняемые файлы не экспортируются.
                    Защита, лицензирование и проверки целостности не обходятся.
                """.trimIndent()
                File(destination, "resource_extraction_report.txt").writeText(report)
                resourceExportDir = destination
                setStatus("Ресурсы готовы к сохранению")
                showResult(report + "\n\nНажми «Сохранить ресурсы ZIP», чтобы создать архив.")
                finishProgress("Извлечение ресурсов завершено")
            } catch (e: Exception) {
                destination.deleteRecursively()
                resourceExportDir = null
                setStatus("Ошибка извлечения ресурсов")
                showResult("Не удалось извлечь ресурсы: ${e.message}")
            } finally {
                archiveCopy.delete()
            }
        }.start()
    }

    private fun createResourceExport() {
        val root = resourceExportDir
        if (root == null || !root.isDirectory || root.walkTopDown().none { it.isFile }) {
            showResult("Сначала выбери JAR/ZIP/APK и извлеки обычные ресурсы.")
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/zip"
            putExtra(Intent.EXTRA_TITLE, "BEBEBE_X_resources.zip")
        }
        startActivityForResult(intent, CREATE_RESOURCE_ZIP)
    }

    private fun writeResourceExport(uri: Uri) {
        Thread {
            try {
                val root = resourceExportDir ?: error("Нет подготовленных ресурсов")
                val files = root.walkTopDown().filter { it.isFile }.toList()
                var bytes = 0L
                val output = contentResolver.openOutputStream(uri)
                    ?: error("Не удалось создать ZIP")
                ZipOutputStream(BufferedOutputStream(output)).use { zip ->
                    files.forEach { file ->
                        val relative = file.relativeTo(root).path.replace('\\', '/')
                        val safe = safePath(relative) ?: return@forEach
                        zip.putNextEntry(ZipEntry(safe))
                        file.inputStream().use { input ->
                            val buffer = ByteArray(8192)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                zip.write(buffer, 0, n)
                                bytes += n
                            }
                        }
                        zip.closeEntry()
                    }
                }
                finishProgress("Экспорт ресурсов завершён")
                setStatus("ZIP с ресурсами сохранён")
                showResult("ЭКСПОРТ РЕСУРСОВ ЗАВЕРШЁН\n\nФайлов: ${files.size}\nОбъём: ${bytes / 1024} КБ\nАрхив сохранён.")
            } catch (e: Exception) {
                setStatus("Ошибка экспорта ресурсов")
                showResult("Не удалось сохранить ZIP ресурсов: ${e.message}")
            }
        }.start()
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
                "BEBEBE_X_5.0_MAX_results.zip"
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

                finishProgress("Экспорт завершён")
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
        private const val PICK_RESOURCES = 104
        private const val CREATE_RESOURCE_ZIP = 105
        private const val CREATE_CRASH_LOG = 106
        private const val CREATE_CFR_MONITOR = 107

        private const val MAX_BYTES = 512L * 1024L * 1024L
    }
}
