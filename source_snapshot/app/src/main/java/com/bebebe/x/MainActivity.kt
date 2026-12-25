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

    private val purple = Color.rgb(198, 239, 112)
    private val dark = Color.rgb(10, 12, 12)
    private val panel = Color.rgb(23, 28, 27)
    private val muted = Color.rgb(145, 157, 151)
    private val cyan = Color.rgb(198, 239, 112)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installCrashDiagnosticsHandler()

        window.statusBarColor = dark
        window.navigationBarColor = dark

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(16))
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
                intArrayOf(Color.rgb(25, 32, 27)),
                dp(8).toFloat()
            )
            elevation = 0f
        }
        val brandLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val brand = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        brand.addView(label("BEBEBE X", 30f, Color.rgb(239, 244, 235), true).apply { letterSpacing = -0.04f })
        brand.addView(label("REVERSE ENGINEERING WORKSPACE", 9f, Color.rgb(198, 239, 112), true).apply { letterSpacing = 0.16f })
        brandLine.addView(brand, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val versionPill = TextView(this).apply {
            text = "BUILD 5.5"
            textSize = 11f
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = rounded(intArrayOf(Color.rgb(43, 53, 42)), dp(5).toFloat())
        }
        brandLine.addView(versionPill)
        hero.addView(brandLine)
        hero.addView(label("АНАЛИЗИРУЙТЕ. ИССЛЕДУЙТЕ. ПОНИМАЙТЕ.", 11f, Color.rgb(179, 190, 179), true).apply {
            setPadding(0, dp(14), 0, dp(2))
        })
        content.addView(hero, matchWrap().apply { bottomMargin = dp(10) })

        val progressCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(15))
            background = rounded(intArrayOf(Color.rgb(23, 28, 27)), dp(8).toFloat())
            elevation = 0f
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
            background = rounded(intArrayOf(Color.rgb(23, 28, 27)), dp(8).toFloat())
        }
        val modeTitle = label("РЕЖИМ ОБРАБОТКИ", 10f, muted, true)
        modeCard.addView(modeTitle)
        val modeChoices = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
        }
        val modeLabels = listOf(
            "Быстрый · CFR + Rust-анализ",
            "Vineflower отдельно · CFR + Vineflower + Rust-анализ",
            "Procyon отдельно · CFR + Procyon + Rust-анализ",
            "Полный · CFR + Vineflower + Procyon + Rust-анализ"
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

        addButton(content, "Анализ отдельной Windows DLL") {
            pickArchive(PICK_DLL)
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
                intArrayOf(Color.rgb(23, 28, 27)),
                dp(7).toFloat()
            )
            elevation = dp(2).toFloat()
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val icon = TextView(this).apply {
            text = glyph
            textSize = 18f
            gravity = Gravity.CENTER
            setTextColor(if (title.contains("Выбрать")) cyan else Color.rgb(176, 190, 177))
            background = rounded(
                intArrayOf(Color.rgb(39, 48, 39)),
                dp(6).toFloat()
            )
        }
        button.addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)))
        val caption = label(title, 14f, Color.rgb(230, 237, 226), true).apply {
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
            PICK_DLL -> processDll(uri)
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

    /** Read generated UTF-8 reports through the bounded Rust filesystem boundary. */
    private fun readTextThroughRust(file: File): String {
        check(file.isFile) { "Файл не найден: ${file.name}" }
        val content = RustBridge.nativeReadTextFile(file.absolutePath)
        check(!content.startsWith("[BEBEBE_RUST_READ_ERROR]")) {
            content.removePrefix("[BEBEBE_RUST_READ_ERROR]").trim()
        }
        return content
    }

    private fun writeCrashLogExport(uri: Uri) {
        Thread {
            try {
                val file = File(filesDir, "bebebe_crash_log.txt")
                val content = if (file.isFile) readTextThroughRust(file)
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

    private fun copyBounded(input: java.io.InputStream, output: java.io.OutputStream, limit: Long) {
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count.toLong()
            require(total <= limit) { "Размер исходного архива превышает лимит ${limit / 1024 / 1024} МБ" }
            output.write(buffer, 0, count)
        }
    }

    private fun extractArchive(
        uri: Uri,
        destination: File,
        onProgress: ((Int, Int) -> Unit)? = null
    ): Int {
        val archiveCopy = File(cacheDir, "bebebe_import_${System.currentTimeMillis()}.zip")
        try {
            if (destination.exists()) {
                check(destination.deleteRecursively()) { "Не удалось очистить папку" }
            }
            check(destination.mkdirs() || destination.isDirectory)
            val raw = contentResolver.openInputStream(uri)
                ?: error("Не удалось открыть выбранный файл")
            raw.use { input ->
                FileOutputStream(archiveCopy).use { output -> copyBounded(input, output, MAX_BYTES) }
            }
            require(archiveCopy.length() >= 22L) { "Файл слишком мал или не является ZIP/JAR/APK" }

            setStatus("Rust: безопасное извлечение архива…")
            val extraction = JSONObject(
                RustBridge.nativeExtractArchive(archiveCopy.absolutePath, destination.absolutePath)
            )
            if (extraction.has("error")) error(extraction.optString("error"))
            val count = extraction.optInt("files", 0)
            onProgress?.invoke(1, 1)

            try {
                val inventory = RustBridge.nativeInspectArchive(archiveCopy.absolutePath)
                File(destination, "rust_archive_inventory.json").writeText(
                    runCatching { JSONObject(inventory).toString(2) }.getOrDefault(inventory)
                )
                try {
                    val analysis = RustBridge.nativeAnalyzeArchive(archiveCopy.absolutePath)
                    File(destination, "rust_class_analysis.json").writeText(
                        runCatching { JSONObject(analysis).toString(2) }.getOrDefault(analysis)
                    )
                } catch (error: Throwable) {
                    File(destination, "rust_class_analysis.json").writeText(
                        JSONObject().put("error", error.message ?: error.javaClass.simpleName).toString(2)
                    )
                }
            } catch (error: Throwable) {
                File(destination, "rust_archive_inventory.json").writeText(
                    JSONObject().put("error", error.message ?: error.javaClass.simpleName).toString(2)
                )
            }

            require(count > 0) {
                "В выбранном файле не найдено записей ZIP. Проверь, что выбран исходный .jar/.apk/.zip."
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

                // Ask Rust for both dependency/source sets in one bounded directory traversal.
                val archiveCodeFiles = filesUnder(destination, "class,jar")
                val classFiles = archiveCodeFiles.filter {
                    it.extension.equals("class", ignoreCase = true)
                }
                val jarFiles = archiveCodeFiles.filter {
                    it.extension.equals("jar", ignoreCase = true)
                }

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

                                                val outputPath = RustBridge.nativeWriteDecompilerJava(
                                                    destination.absolutePath, "cfr", className, javaCode
                                                )
                                                check(!outputPath.startsWith("ERROR:")) { outputPath }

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
                        val sentinelClass = StructClass.create(
                            DataInputFullStream(RustBridge.nativeSentinelClassBytes()),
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
                            val emitted = filesUnder(vineflowerDir, "java").size.coerceIn(0, classFiles.size)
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
                    filesUnder(vineflowerDir, "java").size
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
                val indexResult = JSONObject(
                    RustBridge.nativeCreateClassIndexJar(destination.absolutePath, classIndexJar.absolutePath)
                )
                if (indexResult.has("error")) error(indexResult.optString("error"))

                classFiles.forEachIndexed { index, classFile ->
                    val openedProcyonJars = mutableListOf<JarFile>()
                    try {
                        if (index % 5 == 0 || index == classFiles.lastIndex) {
                            setStatus("Procyon: ${index + 1}/${classFiles.size} CLASS…")
                            updateProgress("Procyon · декомпиляция", index + 1, classFiles.size, if (runVineflower) 4 else 3)
                        }

                        // Android не предоставляет стандартный JDK ClasspathTypeLoader
                        // (он зависит от sun.misc.URLClassPath). Загружаем целевой CLASS
                        val classBytes = checkNotNull(
                            RustBridge.nativeReadClassBytes(classFile.absolutePath)
                        ) { "Rust не смог прочитать CLASS (пустой файл или превышен лимит 16 МиБ)" }
                        val internalName = RustBridge.nativeClassName(classBytes).also { name ->
                            check(!name.startsWith("ERROR:")) { name }
                        }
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
                            val outputPath = RustBridge.nativeWriteDecompilerJava(
                                destination.absolutePath,
                                "procyon",
                                classFile.relativeTo(destination).path,
                                javaCode
                            )
                            check(!outputPath.startsWith("ERROR:")) { outputPath }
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
                            val fallbackResult = RustBridge.nativeCopyDecompilerFallback(
                                destination.absolutePath, fallbackRelative
                            )
                            if (!fallbackResult.startsWith("ERROR:")) procyonFallbacks++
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

                // Rust performs bounded CLASS structure validation and writes asm_analysis.csv.
                setStatus("Rust · проверка структуры CLASS и графа вызовов…")
                val rustStructure = try {
                    JSONObject(RustBridge.nativeAnalyzeProtectionDirectory(destination.absolutePath))
                } catch (error: Throwable) {
                    JSONObject().put("error", error.message ?: error.javaClass.simpleName)
                }
                val rustGraph = rustStructure.optJSONObject("graph")
                val asmOk = rustGraph?.optInt("classes_parsed", 0) ?: 0
                val asmErrors = rustGraph?.optInt("classes_with_errors", classFiles.size - asmOk)
                    ?: classFiles.size
                if (rustStructure.has("error")) {
                    File(destination, "asm_analysis.csv").writeText("file,status\\nERROR,\"${rustStructure.optString("error")}\"\\n")
                }
                updateProgress("Rust · структура CLASS завершена", classFiles.size, classFiles.size, asmStage)

                // Сопоставление результатов трёх декомпиляторов.
                // Все исходные варианты сохраняются; decompiled_best содержит выбор эвристики.
                setStatus("Rust: сравнение качества результатов декомпиляторов…")
                val comparison = JSONObject(RustBridge.nativeCompareDecompilerOutputs(destination.absolutePath))
                if (comparison.has("error")) error(comparison.optString("error"))
                val bestCount = comparison.optInt("best_count")
                val comparisonRows = comparison.optInt("comparison_rows")
                val javaCount = filesUnder(javaDir, "java").size
                updateProgress("Сравнение результатов завершено", comparisonRows, comparisonRows, compareStage)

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

                    Rust: проверено $asmOk CLASS, ошибок $asmErrors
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

    private fun filesUnder(root: File, extension: String = ""): List<File> {
        if (!root.isDirectory) return emptyList()
        val raw = RustBridge.nativeListFiles(root.absolutePath, extension)
        val paths = org.json.JSONArray(raw)
        return (0 until paths.length()).mapNotNull { index ->
            val relative = paths.optString(index)
            if (relative.isBlank()) null else File(root, relative)
        }
    }

    private fun allFiles(): List<File> {
        val root = resultDir ?: return emptyList()
        return filesUnder(root)
    }

    private fun showFiles() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери и обработай архив.")
            return
        }
        Thread {
            try {
                val files = filesUnder(root)
                if (files.isEmpty()) {
                    showResult("Файлы не найдены.")
                    return@Thread
                }
                val listing = files.take(300).joinToString("\n") { it.relativeTo(root).path }
                showResult(
                    "Файлов: ${files.size}\n\n$listing" +
                        if (files.size > 300) "\n\nПоказаны первые 300 файлов." else ""
                )
            } catch (e: Throwable) {
                showResult("Не удалось получить список файлов из Rust: ${e.message}")
            }
        }.start()
    }

    private fun showJavaFiles() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала обработай архив.")
            return
        }
        Thread {
            try {
                val javaFiles = filesUnder(root, "java")
                if (javaFiles.isEmpty()) {
                    showResult("Java-файлы пока не найдены.")
                    return@Thread
                }
                val names = javaFiles.take(200).map { it.relativeTo(root).path }
                runOnUiThread {
                    AlertDialog.Builder(this)
                        .setTitle("Java-файлы: ${javaFiles.size}")
                        .setItems(names.toTypedArray()) { _, which -> showJavaCode(javaFiles[which]) }
                        .setNegativeButton("Закрыть", null)
                        .show()
                }
            } catch (e: Throwable) {
                showResult("Не удалось получить список Java-файлов из Rust: ${e.message}")
            }
        }.start()
    }

    private fun showJavaCode(file: File) {
        try {
            val code = RustBridge.nativeReadTextFile(file.absolutePath)
            if (code.startsWith("[BEBEBE_RUST_READ_ERROR]")) {
                error(code.removePrefix("[BEBEBE_RUST_READ_ERROR] "))
            }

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
        val root = resultDir
        if (query.isEmpty()) {
            showResult("Введи текст для поиска.")
            return
        }
        if (root == null || !root.isDirectory) {
            showResult("Сначала обработай архив.")
            return
        }
        Thread {
            try {
                val raw = RustBridge.nativeSearchDirectory(root.absolutePath, query)
                val result = org.json.JSONArray(raw)
                val matches = (0 until result.length()).map { result.optString(it) }
                showResult(
                    "Поиск: $query\nНайдено: ${matches.size}\n\n" +
                        if (matches.isEmpty()) "Совпадений нет." else matches.joinToString("\n")
                )
            } catch (e: Throwable) {
                showResult("Ошибка поиска Rust: ${e.message ?: e.javaClass.simpleName}")
            }
        }.start()
    }

    private fun showStatistics() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала обработай архив.")
            return
        }
        Thread {
            try {
                setStatus("Rust: расширенная статистика и зависимости…")
                val result = JSONObject(RustBridge.nativeAnalyzeDirectory(root.absolutePath))
                if (result.has("error")) error(result.optString("error"))
                val report = result.optString("report", "Отчёт не получен")
                val summary = report + "\n\nЗависимости: dependency_report.txt"
                setStatus("Статистика и зависимости рассчитаны Rust-ядром")
                showResult(summary)
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Throwable) {
                setStatus("Ошибка Rust-анализа")
                showResult("Не удалось рассчитать статистику: ${e.message ?: e.javaClass.simpleName}")
            }
        }.start()
    }

    private fun analyzeDependencies() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала обработай архив.")
            return
        }
        Thread {
            try {
                setStatus("Rust: анализ зависимостей…")
                RustBridge.nativeAnalyzeDirectory(root.absolutePath).also { raw ->
                    val result = JSONObject(raw)
                    if (result.has("error")) error(result.optString("error"))
                }
                val report = File(root, "dependency_report.txt").takeIf { it.isFile }?.let(::readTextThroughRust)
                    ?: "Отчёт зависимостей не создан."
                setStatus("Анализ зависимостей завершён Rust-ядром")
                showResult(report)
            } catch (e: Throwable) {
                setStatus("Ошибка анализа зависимостей")
                showResult("Не удалось выполнить анализ зависимостей: ${e.message ?: e.javaClass.simpleName}")
            }
        }.start()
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
        try {
            setStatus("Rust: сравнение файлов и SHA-256…")
            val result = JSONObject(RustBridge.nativeCompareDirectories(
                first.absolutePath, second.absolutePath, (resultDir ?: filesDir).absolutePath
            ))
            if (result.has("error")) error(result.optString("error"))
            setStatus("Сравнение завершено Rust-ядром")
            showResult(result.optString("report", "Отчёт сравнения не получен"))
        } catch (e: Throwable) {
            setStatus("Ошибка сравнения")
            showResult("Не удалось сравнить архивы: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun createRecoveredProject() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала обработай архив.")
            return
        }
        Thread {
            try {
                setStatus("Rust: создание восстановленного Gradle-проекта…")
                val result = JSONObject(RustBridge.nativeCreateRecoveredProject(root.absolutePath))
                if (result.has("error")) error(result.optString("error"))
                val report = if (result.has("report")) {
                    result.optString("report")
                } else {
                    readTextThroughRust(File(root, "recovery_report.txt"))
                }
                finishProgress("Gradle-проект создан")
                setStatus("Проект создан Rust-ядром")
                showResult(report + "\n\nПроект включён в следующий экспорт ZIP.")
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Throwable) {
                setStatus("Ошибка восстановления проекта")
                showResult("Не удалось создать Gradle-проект: ${e.message ?: e.javaClass.simpleName}")
            }
        }.start()
    }

    private fun analyzeProtection() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери и обработай APK, JAR или ZIP.")
            return
        }
        Thread {
            try {
                setStatus("Rust: структурный анализ и граф прямых вызовов…")
                val result = JSONObject(RustBridge.nativeAnalyzeProtectionDirectory(root.absolutePath))
                if (result.has("error")) error(result.optString("error"))
                val reportFile = File(root, "protection_analysis_report.txt")
                check(reportFile.isFile) { "Rust не создал protection_analysis_report.txt" }
                val report = readTextThroughRust(reportFile)
                finishProgress("Анализ защиты завершён")
                setStatus("Анализ защиты и граф вызовов выполнены Rust-ядром")
                showResult(report)
                runOnUiThread { exportButton.isEnabled = true }
            } catch (e: Throwable) {
                setStatus("Ошибка Rust-анализа защиты")
                showResult("Не удалось выполнить анализ защиты: ${e.message ?: e.javaClass.simpleName}")
            }
        }.start()
    }

    private fun analyzeModuleCategories() {
        val root = resultDir
        if (root == null || !root.isDirectory) {
            showResult("Сначала выбери архив и дождись его обработки.")
            return
        }

        Thread {
            try {
                setStatus("Статическая инвентаризация модулей через Rust…")
                val nativeResult = RustBridge.nativeAnalyzeModuleInventory(root.absolutePath)
                val result = JSONObject(nativeResult)
                if (result.has("error")) {
                    error(result.optString("error", "Ошибка Rust-инвентаризации"))
                }

                val total = result.optInt("catalog_items", 0)
                val pathMatches = result.optInt("matched_by_path", 0)
                val textMatches = result.optInt("matched_by_text_only", 0)
                val noEvidence = result.optInt("no_evidence", 0)
                val jsonScanned = result.optInt("json_scanned", 0)
                val javaScanned = result.optInt("java_scanned", 0)
                val summary = buildString {
                    appendLine("СТАТИЧЕСКАЯ ИНВЕНТАРИЗАЦИЯ МОДУЛЕЙ · RUST CORE")
                    appendLine()
                    appendLine("Записей каталога: $total")
                    appendLine("JSON-файлов просмотрено: $jsonScanned")
                    appendLine("Java-файлов просмотрено: $javaScanned")
                    appendLine("Совпадений в путях: $pathMatches")
                    appendLine("Текстовых упоминаний: $textMatches")
                    appendLine("Без статических совпадений: $noEvidence")
                    appendLine()
                    appendLine("Созданы module_categories_report.txt, module_inventory.csv и module_inventory.html.")
                    appendLine("Совпадения по именам не доказывают наличие или работоспособность реализации.")
                }
                finishProgress("Инвентаризация модулей завершена")
                setStatus("Отчёты каталога созданы Rust-ядром")
                showResult(summary)
                runOnUiThread { exportButton.isEnabled = true }
            } catch (error: Throwable) {
                setStatus("Ошибка Rust-инвентаризации")
                showResult("Не удалось выполнить инвентаризацию модулей: " + (error.message ?: error.javaClass.simpleName))
            }
        }.start()
    }

    private fun processDll(uri: Uri) {
        Thread {
            val copy = File(cacheDir, "bebebe_dll_${System.currentTimeMillis()}.dll")
            try {
                setStatus("Rust: анализ отдельной DLL…")
                val raw = contentResolver.openInputStream(uri)
                    ?: error("Не удалось открыть выбранную DLL")
                raw.use { input ->
                    FileOutputStream(copy).use { output ->
                        copyBounded(input, output, MAX_DLL_BYTES)
                    }
                }
                require(copy.length() >= 64L) { "Файл слишком мал для PE/DLL" }
                val result = JSONObject(RustBridge.nativeInspectDll(copy.absolutePath))
                if (result.has("error")) error(result.optString("error"))
                val reportDir = File(filesDir, "bebebe_dll_reports").apply {
                    check(mkdirs() || isDirectory) { "Не удалось создать папку отчётов" }
                }
                val reportFile = File(reportDir, "dll_report_${System.currentTimeMillis()}.json")
                reportFile.writeText(result.toString(2))
                val architecture = result.optString("machine_name", "не определена")
                val clr = result.optBoolean("clr_runtime_present", false)
                val metadataVersion = result.optString("dotnet_metadata_version", "")
                val moduleName = result.optString("dotnet_module_name", "")
                val dotnetTypes = result.optJSONArray("dotnet_types")
                val typeLines = dotnetTypes?.let { array ->
                    (0 until minOf(array.length(), 12)).mapNotNull { index ->
                        val item = array.optJSONObject(index) ?: return@mapNotNull null
                        val namespace = item.optString("namespace", "")
                        val name = item.optString("name", "")
                        val methods = item.optJSONArray("methods")
                        val ilSizes = item.optJSONArray("method_il_sizes")
                        val ilPrefixes = item.optJSONArray("method_il_prefixes")
                        val ilInstructions = item.optJSONArray("method_il_instructions")
                        val methodNames = methods?.let { methodArray ->
                            (0 until minOf(methodArray.length(), 8)).map { methodIndex ->
                                val methodName = methodArray.optString(methodIndex)
                                val ilSize = ilSizes?.opt(methodIndex)
                                val prefix = ilPrefixes?.opt(methodIndex)
                                val decoded = ilInstructions?.optJSONArray(methodIndex)
                                val sizeLabel = if (ilSize is Number) " [IL: $ilSize байт]" else ""
                                val prefixLabel = if (prefix is String && prefix.isNotBlank()) " {bytes: $prefix}" else ""
                                val decodedLabel = decoded?.let { lines ->
                                    (0 until minOf(lines.length(), 6)).joinToString(" | ") { lines.optString(it) }
                                }.orEmpty()
                                "$methodName$sizeLabel$prefixLabel" + if (decodedLabel.isBlank()) "" else " {IL: $decodedLabel}"
                            }
                        } ?: emptyList()
                        if (name.isBlank()) null else "• " + (if (namespace.isBlank()) name else "$namespace.$name") +
                            (if (methodNames.isEmpty()) "" else " — " + methodNames.joinToString())
                    }
                } ?: emptyList()
                val metadataStreams = result.optJSONArray("dotnet_metadata_streams")
                val metadataStreamNames = metadataStreams?.let { array ->
                    (0 until array.length()).mapNotNull { index -> array.optString(index).takeIf { it.isNotBlank() } }
                } ?: emptyList()
                val sections = result.optJSONArray("sections")?.length() ?: 0
                val imports = result.optJSONArray("imports")?.length() ?: 0
                val exports = result.optJSONArray("exports")?.length() ?: 0
                val message = """
                    PE / DLL АНАЛИЗ · RUST

                    Файл: ${queryName(uri)}
                    Архитектура: $architecture
                    CLR/.NET runtime: ${if (clr) "обнаружен" else "не обнаружен"}
                    Имя .NET-модуля: ${moduleName.ifBlank { "не найдено" }}
                    Версия .NET metadata: ${metadataVersion.ifBlank { "не найдена" }}
                    Потоки metadata: ${metadataStreamNames.joinToString().ifBlank { "не найдены" }}
                    .NET-типы: ${dotnetTypes?.length() ?: 0}
                    ${typeLines.joinToString("\\n").ifBlank { "Имена типов/методов не извлечены" }}
                    Секции: $sections
                    Библиотеки/импорты: $imports
                    Экспорты: $exports

                    Это статический анализ PE/.NET metadata. IL — ограниченный разбор поддерживаемых инструкций; неизвестные опкоды пропускаются. Это не исходный C#.
                    Отчёт JSON сохранён: ${reportFile.absolutePath}
                """.trimIndent()
                setStatus("Анализ DLL завершён")
                runOnUiThread { showResult(message) }
            } catch (error: Throwable) {
                val message = error.message ?: error.javaClass.simpleName
                setStatus("Ошибка анализа DLL")
                runOnUiThread { showResult("Не удалось проанализировать DLL: $message") }
            } finally {
                copy.delete()
            }
        }.start()
    }

    private fun processResourceArchive(uri: Uri) {
        Thread {
            val destination = File(filesDir, "bebebe_resource_export")
            val archiveCopy = File(cacheDir, "bebebe_resources_${System.currentTimeMillis()}.zip")
            try {
                setStatus("Извлечение обычных ресурсов через Rust…")
                if (destination.exists()) {
                    check(destination.deleteRecursively()) { "Не удалось очистить старую папку ресурсов" }
                }
                check(destination.mkdirs() || destination.isDirectory)

                val raw = contentResolver.openInputStream(uri)
                    ?: error("Не удалось открыть выбранный архив")
                raw.use { input ->
                    FileOutputStream(archiveCopy).use { output -> copyBounded(input, output, MAX_BYTES) }
                }
                require(archiveCopy.length() >= 22L) { "Файл не похож на JAR/ZIP/APK" }

                val nativeResult = RustBridge.nativeExtractResources(
                    archiveCopy.absolutePath,
                    destination.absolutePath
                )
                val resultJson = JSONObject(nativeResult)
                if (resultJson.has("error")) {
                    error(resultJson.optString("error", "Ошибка Rust-извлечения"))
                }
                val extracted = resultJson.optInt("extracted_files", 0)
                require(extracted > 0) {
                    "Не найдено поддерживаемых файлов ресурсов (изображений, JSON, XML, конфигов, шрифтов или аудио)."
                }
                val totalBytes = filesUnder(destination).sumOf { it.length() }
                val report = """
                    ИЗВЛЕЧЕНИЕ РЕСУРСОВ ЗАВЕРШЕНО · RUST CORE

                    Источник: ${queryName(uri)}
                    Извлечено файлов данных: $extracted
                    Объём: ${totalBytes / 1024} КБ

                    Rust использовал allowlist обычных ресурсов и проверку путей назначения.
                    CLASS, DEX, JAR, APK, DLL, SO и другие исполняемые файлы не экспортируются.
                    Защита, лицензирование и проверки целостности не обходятся.
                """.trimIndent()
                File(destination, "resource_extraction_report.txt").writeText(report)
                resourceExportDir = destination
                setStatus("Ресурсы извлечены Rust-ядром и готовы к сохранению")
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
        if (root == null || !root.isDirectory) {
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
            val nativeZip = File(cacheDir, "bebebe_resource_export_${System.currentTimeMillis()}.zip")
            try {
                val root = resourceExportDir ?: error("Нет подготовленных ресурсов")
                setStatus("Упаковка ресурсов через Rust…")
                val nativeResult = RustBridge.nativeCreateResourceZip(
                    root.absolutePath,
                    nativeZip.absolutePath
                )
                val resultJson = JSONObject(nativeResult)
                if (resultJson.has("error")) {
                    error(resultJson.optString("error", "Ошибка Rust-упаковки"))
                }
                val files = resultJson.optInt("files", 0)
                val bytes = resultJson.optLong("bytes", 0L)
                require(nativeZip.isFile && nativeZip.length() > 0L) { "Rust не создал ZIP-файл" }
                val output = contentResolver.openOutputStream(uri)
                    ?: error("Не удалось создать ZIP в выбранном месте")
                output.use { destination ->
                    nativeZip.inputStream().use { input -> input.copyTo(destination) }
                }
                finishProgress("Экспорт ресурсов завершён")
                setStatus("ZIP с ресурсами упакован Rust-ядром и сохранён")
                showResult(
                    "ЭКСПОРТ РЕСУРСОВ ЗАВЕРШЁН · RUST CORE\\n\\n" +
                    "Файлов: $files\\nОбъём исходных данных: ${bytes / 1024} КБ\\n" +
                    "ZIP сохранён. Исполняемые файлы не включались."
                )
            } catch (e: Exception) {
                setStatus("Ошибка экспорта ресурсов")
                showResult("Не удалось сохранить ZIP ресурсов: ${e.message}")
            } finally {
                nativeZip.delete()
            }
        }.start()
    }

    private fun createExport() {
        if (resultDir == null || resultDir?.isDirectory != true) {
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
            val tempZip = File(cacheDir, "bebebe_export_${System.currentTimeMillis()}.zip")
            try {
                val root = resultDir ?: error("Нет папки с результатами")
                setStatus("Rust: создание ZIP…")
                val result = JSONObject(RustBridge.nativeCreateDirectoryZip(root.absolutePath, tempZip.absolutePath))
                if (result.has("error")) error(result.optString("error"))
                val entries = result.optInt("files")
                val bytes = result.optLong("bytes")
                val output = contentResolver.openOutputStream(uri)
                    ?: error("Не удалось открыть выбранное место сохранения")
                tempZip.inputStream().use { input ->
                    output.use { destination ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            destination.write(buffer, 0, count)
                        }
                        destination.flush()
                    }
                }
                finishProgress("Экспорт завершён")
                showResult(
                    "ЭКСПОРТ ЗАВЕРШЁН\n\nФайлов в ZIP: $entries\nЗаписано данных: ${bytes / 1024 / 1024} МБ\n\nАрхив сохранён."
                )
            } catch (e: Throwable) {
                showResult("Ошибка экспорта Rust: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                tempZip.delete()
            }
        }.start()
    }

    companion object {
        private const val PICK_FILE = 100
        private const val PICK_DLL = 108
        private const val PICK_FIRST = 101
        private const val PICK_SECOND = 102
        private const val CREATE_ZIP = 103
        private const val PICK_RESOURCES = 104
        private const val CREATE_RESOURCE_ZIP = 105
        private const val CREATE_CRASH_LOG = 106
        private const val CREATE_CFR_MONITOR = 107

        private const val MAX_BYTES = 512L * 1024L * 1024L
        private const val MAX_DLL_BYTES = 256L * 1024L * 1024L
    }
}
