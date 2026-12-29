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
    private var selectedProcessingMode = 3
    private val archiveProcessing = AtomicBoolean(false)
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

        val engineStrip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(12), 0, 0)
        }
        listOf("CFR", "VINEFLOWER", "PROCYON").forEachIndexed { index, engine ->
            val chip = TextView(this).apply {
                text = engine
                textSize = 9f
                letterSpacing = 0.08f
                typeface = Typeface.DEFAULT_BOLD
                gravity = Gravity.CENTER
                setTextColor(if (index == 0) Color.rgb(10, 12, 12) else Color.rgb(205, 218, 202))
                setPadding(dp(9), dp(7), dp(9), dp(7))
                background = rounded(
                    intArrayOf(if (index == 0) cyan else Color.rgb(39, 49, 41)),
                    dp(5).toFloat()
                )
            }
            engineStrip.addView(chip, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(7) })
        }
        hero.addView(engineStrip)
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
            "Полный · все 3 движка + Rust-анализ · рекомендуется"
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
        content.addView(sectionTitle("01 / WORKSPACE"))
        content.addView(sectionTitle("ИМПОРТ И ИЗВЛЕЧЕНИЕ"))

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

        content.addView(sectionTitle("НАВИГАЦИЯ ПО РЕЗУЛЬТАТАМ"))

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

        content.addView(sectionTitle("АНАЛИЗ И ДИАГНОСТИКА"))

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

        content.addView(sectionTitle("02 / OUTPUT & REPORTS"))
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

        content.addView(sectionTitle("03 / CODE SEARCH"))
        content.addView(sectionTitle("ПОИСК ПО ФАЙЛАМ"))
        searchInput = EditText(this).apply {
            hint = "Введите текст для поиска"
            setTextColor(Color.WHITE)
            setHintTextColor(muted)
            textSize = 14f
            setSingleLine(true)
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = rounded(intArrayOf(panel, panel), dp(13).toFloat())
        }
        searchInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH) {
                searchFiles()
                true
            } else false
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

    private fun rounded(colors: IntArray, radius: Float): GradientDrawable {
        // GradientDrawable may create a LinearGradient internally; Android requires
        // at least two colors. Duplicate a single color to keep a solid-looking fill.
        val safeColors = when {
            colors.isEmpty() -> intArrayOf(Color.TRANSPARENT, Color.TRANSPARENT)
            colors.size == 1 -> intArrayOf(colors[0], colors[0])
            else -> colors
        }
        return GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            safeColors
        ).apply { cornerRadius = radius }
    }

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
                if (title.contains("Выбрать APK")) {
                    intArrayOf(Color.rgb(198, 239, 112), Color.rgb(157, 211, 91))
                } else {
                    intArrayOf(Color.rgb(23, 28, 27), Color.rgb(23, 28, 27))
                },
                dp(if (title.contains("Выбрать APK")) 9 else 7).toFloat()
            )
            elevation = if (title.contains("Выбрать APK")) dp(3).toFloat() else dp(1).toFloat()
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val icon = TextView(this).apply {
            text = glyph
            textSize = 18f
            gravity = Gravity.CENTER
            setTextColor(if (title.contains("Выбрать")) Color.rgb(10, 12, 12) else Color.rgb(176, 190, 177))
            background = rounded(
                intArrayOf(Color.rgb(39, 48, 39)),
                dp(6).toFloat()
            )
        }
        button.addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)))
        val caption = label(title, 14f, if (title.contains("Выбрать APK")) Color.rgb(10, 12, 12) else Color.rgb(230, 237, 226), true).apply {
            setPadding(dp(13), 0, dp(4), 0)
        }
        button.addView(caption, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val arrow = label("›", 25f, if (title.contains("Выбрать APK")) Color.rgb(10, 12, 12) else muted, false)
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
                // Keep diagnostics bounded so repeated crashes cannot consume app storage.
                if (crashFile.length() > 512L * 1024L) {
                    val previousFile = File(filesDir, "bebebe_crash_log_previous.txt")
                    if (previousFile.exists()) previousFile.delete()
                    if (!crashFile.renameTo(previousFile)) crashFile.delete()
                }
                val trace = runCatching { throwable.stackTraceToString() }
                    .getOrDefault(throwable.javaClass.name)
                    .take(128 * 1024)
                crashFile.appendText(
                    "\n=== APP CRASH ===\n" +
                    "time=${java.util.Date()}\nthread=${thread.name}\n" +
                    trace + "\n"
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
                // Crash export must still work when the native library itself failed to load.
                val content = if (file.isFile) file.readText()
                    else "Журнал аварийного завершения пока пуст."
                val previousFile = File(filesDir, "bebebe_crash_log_previous.txt")
                val previousContent = if (previousFile.isFile) previousFile.readText() else ""
                val exportContent = listOf(previousContent, content).filter { it.isNotBlank() }.joinToString("\n\n")
                contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                    it.write(exportContent)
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
            val extraction = RustBridge.nativeExtractArchive(archiveCopy.absolutePath, destination.absolutePath)
            val validatedCount = RustBridge.nativeValidateArchiveExtraction(extraction)
            if (validatedCount.startsWith("[BEBEBE_RUST_VALIDATION_ERROR]")) {
                error(validatedCount.removePrefix("[BEBEBE_RUST_VALIDATION_ERROR]").trim())
            }
            val count = validatedCount.toIntOrNull() ?: error("Rust вернул некорректное число извлечённых файлов")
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
        if (!archiveProcessing.compareAndSet(false, true)) {
            showResult("Обработка уже выполняется. Дождись завершения текущего анализа перед запуском следующего.")
            return
        }
        // Freeze the selected mode for this run; UI changes must not alter an active job.
        val processingMode = selectedProcessingMode
        Thread {
            try {
                taskStartedAtMs = System.currentTimeMillis()
                val runVineflower = processingMode == 1 || processingMode == 3
                val runProcyon = processingMode == 2 || processingMode == 3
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

                // Run the existing bounded Rust protection analysis as part of ordinary
                // decompilation. This is diagnostic only: it never patches the input,
                // disables checks, or blocks the decompiler engines.
                setStatus("Rust: автоматический анализ защиты перед декомпиляцией…")
                updateProgress("Анализ защиты", 0, 1, 1)
                try {
                    val protectionRaw = RustBridge.nativeAnalyzeProtectionDirectory(destination.absolutePath)
                    val protectionValidation = RustBridge.nativeValidateProtectionAnalysis(protectionRaw)
                    if (protectionValidation.startsWith("[BEBEBE_RUST_VALIDATION_ERROR]")) {
                        error(protectionValidation.removePrefix("[BEBEBE_RUST_VALIDATION_ERROR]").trim())
                    }
                    val protectionReport = File(destination, "protection_analysis_report.txt")
                    check(protectionReport.isFile) { "Rust не создал отчёт анализа защиты" }
                    File(destination, "protection_analysis_status.txt").writeText(
                        "Автоматический анализ защиты выполнен перед обычной декомпиляцией.\n" +
                            "Отчёт: protection_analysis_report.txt\n" +
                            "Режим: только статическая диагностика; исходный архив и классы не изменялись.\n"
                    )
                    setStatus("Анализ защиты завершён; запускается обычная декомпиляция…")
                } catch (protectionError: Throwable) {
                    // Protection diagnostics are best-effort and must not prevent
                    // CFR/Vineflower/Procyon from processing otherwise valid classes.
                    File(destination, "protection_analysis_status.txt").writeText(
                        "Автоматический анализ защиты не завершён: " +
                            (protectionError.message ?: protectionError.javaClass.simpleName) + "\n" +
                            "Обычная декомпиляция продолжена без диагностического отчёта.\n"
                    )
                    setStatus("Анализ защиты недоступен; продолжается обычная декомпиляция…")
                }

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
                    // Deep reconstruction profile: ask CFR to recover common
                    // compiler sugar and structured constructs from obfuscated bytecode.
                    // The CFR implementation itself remains untouched.
                    val options = mapOf(
                        "silent" to "true",
                        "recover" to "true",
                        "sugar" to "true",
                        "decodelambdas" to "true",
                        "decodeenums" to "true",
                        "decodefinally" to "true",
                        "decodestringswitch" to "true",
                        "removeboilerplate" to "true",
                        "removeinnerclasssynthetics" to "true",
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
                                    "CLASS_ERROR: index=${index + 1}; file=${classFile.name}; " +
                                        "${classError.stackTraceToString()}\n"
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
                    // Deep reconstruction profile for modern Java bytecode:
                    // restore generic signatures, enums, assertions, switch expressions,
                    // exception/finally structure, and local-variable information where
                    // the class file still contains enough metadata.
                    // Vineflower's implementation is not modified.
                    val vineflowerOptions = mapOf(
                        "include-runtime" to "0",
                        "decompile-generics" to "1",
                        "decompile-enums" to "1",
                        "decompile-assert" to "1",
                        "decompile-switch-expressions" to "1",
                        "decompile-try-resources" to "1",
                        "decompile-finally" to "1",
                        "decompile-lvt" to "1",
                        "decompile-inner" to "1",
                        "decompile-lambda" to "1",
                        "remove-bridge" to "1",
                        "remove-synthetic" to "1",
                        "rename-ambiguous-classes" to "1",
                        "use-method-parameters" to "1"
                    )
                    val vineflower = Fernflower(
                        DirectoryResultSaver(vineflowerDir),
                        vineflowerOptions,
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
                    // Some Vineflower builds emit flat Java files even when package
                    // declarations are present. Rebuild the package tree from source
                    // declarations without changing Vineflower itself.
                    val normalized = normalizeJavaPackageTree(vineflowerDir)
                    File(destination, "vineflower_layout.txt").writeText(
                        "Package paths normalized: ${normalized.moved}\n" +
                        "Name collisions preserved with suffixes: ${normalized.collisions}\n",
                        Charsets.UTF_8
                    )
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
                // Keep a manifest so the Rust quality selector never mistakes copied
                // CFR/Vineflower fallback files for genuine Procyon output.
                val procyonFallbackManifest = File(destination, "procyon_fallbacks.txt")
                procyonFallbackManifest.writeText("")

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
                val indexResult = RustBridge.nativeCreateClassIndexJar(
                    destination.absolutePath, classIndexJar.absolutePath
                )
                val indexValidation = RustBridge.nativeValidateClassIndexResult(indexResult)
                if (indexValidation.startsWith("[BEBEBE_RUST_VALIDATION_ERROR]")) {
                    error(indexValidation.removePrefix("[BEBEBE_RUST_VALIDATION_ERROR]").trim())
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
                            if (!fallbackResult.startsWith("ERROR:")) {
                                procyonFallbacks++
                                procyonFallbackManifest.appendText(fallbackRelative.replace('\\', '/') + "\n")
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

                // Rust performs bounded CLASS structure validation and writes asm_analysis.csv.
                setStatus("Rust · проверка структуры CLASS и графа вызовов…")
                val graphSummary = try {
                    val rawStructure = RustBridge.nativeAnalyzeProtectionDirectory(destination.absolutePath)
                    RustBridge.nativeSummarizeProtectionGraph(rawStructure, classFiles.size)
                } catch (error: Throwable) {
                    "[BEBEBE_RUST_GRAPH_ERROR] " + (error.message ?: error.javaClass.simpleName)
                }
                val graphErrorPrefix = "[BEBEBE_RUST_GRAPH_ERROR]"
                val graphError = graphSummary.startsWith(graphErrorPrefix)
                val graphCounts = if (graphError) emptyList() else graphSummary.split(",", limit = 2)
                if (graphError) {
                    val message = graphSummary.removePrefix(graphErrorPrefix).trim()
                    File(destination, "asm_analysis.csv").writeText("file,status\nERROR,\"$message\"\n")
                }
                check(graphError || graphCounts.size == 2) { "Некорректная сводка графа Rust" }
                val asmOk = if (graphError) 0 else graphCounts[0].toInt()
                val asmErrors = if (graphError) classFiles.size else graphCounts[1].toInt()
                updateProgress("Rust · структура CLASS завершена", classFiles.size, classFiles.size, asmStage)

                // Сопоставление результатов трёх декомпиляторов.
                // Все исходные варианты сохраняются; decompiled_best содержит выбор эвристики.
                setStatus("Rust: сравнение качества результатов декомпиляторов…")
                val rawComparison = RustBridge.nativeCompareDecompilerOutputs(destination.absolutePath)
                val comparison = RustBridge.nativeSummarizeDecompilerComparison(rawComparison)
                if (comparison.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(comparison.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
                val comparisonCounts = comparison.split(",", limit = 2)
                check(comparisonCounts.size == 2) { "Некорректная сводка сравнения Rust" }
                val bestCount = comparisonCounts[0].toInt()
                val comparisonRows = comparisonCounts[1].toInt()
                val javaCount = filesUnder(javaDir, "java").size

                // Export a human-readable index beside the preserved directory tree.
                // This makes the ZIP self-describing without flattening package paths.
                val outputIndex = buildString {
                    appendLine("BEBEBE X — ИНДЕКС РЕЗУЛЬТАТОВ")
                    appendLine("Исходный архив: $sourceName")
                    appendLine("Извлечено файлов: $extracted")
                    appendLine("CLASS-файлов: ${classFiles.size}")
                    appendLine("JAR-файлов: ${jarFiles.size}")
                    appendLine()
                    appendLine("СТРУКТУРА")
                    appendLine("Экспортный ZIP: sources/{cfr,vineflower,procyon,best}/, resources/, libraries/, reports/.")
                    appendLine("Внутренние результаты движков сохраняют исходную структуру пакетов.")
                    appendLine("Вложенные JAR/ZIP сохраняются в libraries/ с путями относительно исходного архива.")
                    appendLine("input files remain in their original archive-relative paths.")
                    appendLine("decompiled/ — исходники CFR")
                    appendLine("decompiled_vineflower/ — исходники Vineflower")
                    appendLine("decompiled_procyon/ — исходники Procyon (включая явно отмеченные fallback-копии)")
                    appendLine("decompiled_best/ — выбранный вариант; путь пакета сохранён")
                    appendLine("rust_archive_inventory.json — инвентаризация архива")
                    appendLine("rust_class_analysis.json — анализ CLASS-структур")
                    appendLine("protection_analysis_report.txt — статические индикаторы защиты, если анализ завершён")
                    appendLine("asm_analysis.csv — статический анализ байткода")
                    appendLine("engine_comparison.csv — сравнение исходников декомпиляторов")
                    appendLine()
                    appendLine("РЕЗУЛЬТАТЫ")
                    appendLine("CFR Java: ${filesUnder(File(destination, "decompiled"), "java").size}")
                    appendLine("Vineflower Java: ${filesUnder(File(destination, "decompiled_vineflower"), "java").size}")
                    appendLine("Procyon Java: ${filesUnder(File(destination, "decompiled_procyon"), "java").size}")
                    appendLine("Best Java: $bestCount")
                    appendLine("Строк сравнения: $comparisonRows")
                    appendLine()
                    appendLine("ВАЖНО")
                    appendLine("Папки пакетов и вложенные пути сохраняются; файлы разных движков не смешиваются.")
                    appendLine("decompiled_best — эвристический выбор, а не гарантия компилируемости.")
                    appendLine("Анализ защиты и ASM является статическим и диагностическим; он не снимает защиту и не изменяет классы.")
                    appendLine("Rust reconstruction/CFG отчёты не являются полной реконструкцией Java-исходников.")
                }
                File(destination, "RESULTS_INDEX.txt").writeText(outputIndex, Charsets.UTF_8)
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
                    Режим: ${listOf("Быстрый", "Vineflower отдельно", "Procyon отдельно", "Полный анализ")[processingMode]}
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

                    ${if (vineflowerErrorMessage.isNotBlank()) "ОШИБКА VINEFLOWER:\n$vineflowerErrorMessage" else ""}
                    ${if (procyonErrorDetails.isNotBlank()) "ОШИБКИ PROCYON (первые записи):\n" + procyonErrorDetails.lines().take(18).joinToString("\n") else ""}
                    """.trimIndent()
                )

            } catch (e: Exception) {
                setStatus("Ошибка обработки")
                showResult("Ошибка: ${e.message}")
            } finally {
                archiveProcessing.set(false)
            }
        }.start()
    }

    private data class JavaLayoutResult(val moved: Int, val collisions: Int)

    /**
     * Restores the directory hierarchy from Java package declarations.
     * The decompiler output is treated as data: only regular .java files inside
     * the selected engine directory are moved, and canonical-path checks prevent
     * writes outside that directory.
     */
    private fun normalizeJavaPackageTree(root: File): JavaLayoutResult {
        if (!root.isDirectory) return JavaLayoutResult(0, 0)
        val canonicalRoot = root.canonicalFile
        val candidates = filesUnder(root, "java").sortedBy { it.relativeTo(root).path }
        var moved = 0
        var collisions = 0
        val packagePattern = Regex("""(?m)^\s*package\s+([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\s*;""")
        for (source in candidates) {
            if (!source.isFile || !source.canonicalFile.toPath().startsWith(canonicalRoot.toPath())) continue
            val text = try { source.readText(Charsets.UTF_8) } catch (_: Exception) { continue }
            val packageName = packagePattern.find(text)?.groupValues?.getOrNull(1) ?: continue
            val packageParts = packageName.split('.')
            if (packageParts.any { it == "." || it == ".." || it.contains('/') || it.contains('\\') }) continue
            val packageDir = packageParts.fold(canonicalRoot) { parent, part -> File(parent, part) }
            val targetDir = packageDir.canonicalFile
            if (!targetDir.toPath().startsWith(canonicalRoot.toPath())) continue
            if (source.parentFile.canonicalFile == targetDir) continue
            if (!targetDir.exists() && !targetDir.mkdirs()) continue
            val stem = source.name.removeSuffix(".java")
            var target = File(targetDir, source.name)
            var suffix = 2
            while (target.exists()) {
                collisions++
                target = File(targetDir, "${stem}__duplicate_${suffix}.java")
                suffix++
            }
            try {
                if (source.renameTo(target)) moved++
                else {
                    source.copyTo(target, overwrite = false)
                    if (source.delete()) moved++
                }
            } catch (_: Exception) { /* leave the original output untouched on failure */ }
        }
        return JavaLayoutResult(moved, collisions)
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
        if (root == null || !root.isDirectory) { showResult("Сначала обработай архив."); return }
        Thread {
            try {
                val preferredRoot = File(root, "decompiled_best").takeIf { it.isDirectory } ?: File(root, "decompiled").takeIf { it.isDirectory } ?: root
                val javaFiles = filesUnder(preferredRoot, "java").sortedBy { it.relativeTo(preferredRoot).path.lowercase() }
                if (javaFiles.isEmpty()) { showResult("Java-файлы пока не найдены."); return@Thread }
                runOnUiThread {
                    val panel = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(18), dp(12), dp(18), dp(8)) }
                    val filter = EditText(this).apply {
                        hint = "Фильтр по имени класса или пакету"; setSingleLine(true); textSize = 14f
                        setTextColor(Color.WHITE); setHintTextColor(muted); setPadding(dp(12), dp(10), dp(12), dp(10))
                        background = rounded(intArrayOf(this@MainActivity.panel, this@MainActivity.panel), dp(7).toFloat())
                    }
                    panel.addView(filter, matchWrap())
                    val counter = label("${javaFiles.size} Java-файлов", 11f, muted)
                    panel.addView(counter)
                    val list = ListView(this).apply {
                        divider = android.graphics.drawable.ColorDrawable(Color.rgb(42, 49, 44))
                        dividerHeight = dp(1); isFastScrollEnabled = true
                    }
                    val adapter = android.widget.ArrayAdapter<String>(this, android.R.layout.simple_list_item_1,
                        javaFiles.map { it.relativeTo(preferredRoot).path })
                    list.adapter = adapter
                    panel.addView(list, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(440)))
                    val dialog = AlertDialog.Builder(this).setTitle("CODE EXPLORER · ${javaFiles.size}")
                        .setView(panel).setNegativeButton("Закрыть", null).create()
                    list.setOnItemClickListener { _, _, position, _ ->
                        val relative = adapter.getItem(position) ?: return@setOnItemClickListener
                        dialog.dismiss(); showJavaCode(File(preferredRoot, relative))
                    }
                    filter.addTextChangedListener(object : android.text.TextWatcher {
                        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                            val query = s?.toString()?.trim().orEmpty()
                            adapter.clear()
                            adapter.addAll(javaFiles.asSequence().map { it.relativeTo(preferredRoot).path }
                                .filter { it.contains(query, ignoreCase = true) }.take(500).toList())
                            counter.text = "Показано: ${adapter.count} · всего: ${javaFiles.size}"
                        }
                        override fun afterTextChanged(s: android.text.Editable?) = Unit
                    })
                    dialog.show()
                }
            } catch (e: Throwable) { showResult("Не удалось получить список Java-файлов из Rust: ${e.message}") }
        }.start()
    }

    private fun highlightJava(source: String, query: String = ""): CharSequence {
        val styled = android.text.SpannableString(source)
        fun paint(pattern: String, color: Int) {
            val matcher = java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.MULTILINE).matcher(source)
            while (matcher.find()) styled.setSpan(android.text.style.ForegroundColorSpan(color),
                matcher.start(), matcher.end(), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        paint("\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'", Color.rgb(198, 239, 112))
        paint("//[^\n]*|/\\*[\\s\\S]*?\\*/", Color.rgb(119, 145, 124))
        paint("@[A-Za-z_][A-Za-z0-9_]*", Color.rgb(220, 174, 255))
        paint("\\b(package|import|public|protected|private|static|final|abstract|class|interface|enum|record|extends|implements|new|return|throw|throws|try|catch|finally|if|else|switch|case|default|for|while|do|break|continue|this|super|void|boolean|byte|short|int|long|float|double|char|null|true|false|instanceof|synchronized|volatile|transient|native|strictfp)\\b", Color.rgb(115, 177, 255))
        paint("\\b[0-9]+(?:\\.[0-9]+)?[fFdDlL]?\\b", Color.rgb(255, 190, 120))
        if (query.isNotBlank()) {
            var from = 0
            while (from < source.length) {
                val found = source.indexOf(query, from, ignoreCase = true)
                if (found < 0) break
                styled.setSpan(android.text.style.BackgroundColorSpan(Color.rgb(91, 82, 35)),
                    found, found + query.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                from = found + query.length.coerceAtLeast(1)
            }
        }
        return styled
    }

    private fun showJavaCode(file: File) {
        try {
            val root = resultDir ?: error("Нет каталога результатов")
            val engineDirs = listOf(
                "BEST" to File(root, "decompiled_best"),
                "CFR" to File(root, "decompiled"),
                "VINEFLOWER" to File(root, "decompiled_vineflower"),
                "PROCYON" to File(root, "decompiled_procyon")
            )
            val sourceRoot = engineDirs.firstOrNull { file.absolutePath.startsWith(it.second.absolutePath + File.separator) }?.second ?: file.parentFile ?: root
            val relative = file.relativeTo(sourceRoot).path
            val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(12), dp(8), dp(12), dp(8)); setBackgroundColor(Color.rgb(14, 18, 16)) }
            val tabs = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            var activeCode = ""
            var activeEngine = ""
            content.addView(tabs, matchWrap())
            val methodBar = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(5), 0, dp(5))
            }
            val methodButton = Button(this).apply {
                text = "ПЕРЕЙТИ К МЕТОДУ"
                textSize = 10f
                isAllCaps = false
                setTextColor(Color.rgb(205, 235, 190))
                background = rounded(intArrayOf(Color.rgb(39, 55, 39), Color.rgb(27, 38, 29)), dp(6).toFloat())

            }
            methodBar.addView(methodButton, LinearLayout.LayoutParams(
                0, dp(38), 1f
            ).apply { marginEnd = dp(6) })
            val copyButton = Button(this).apply {
                text = "КОПИРОВАТЬ"
                textSize = 10f
                isAllCaps = false
                setTextColor(Color.rgb(205, 235, 190))
                background = rounded(intArrayOf(Color.rgb(39, 55, 39), Color.rgb(27, 38, 29)), dp(6).toFloat())
                setOnClickListener {
                    if (activeCode.isBlank()) {
                        showResult("Нет загруженного исходника для копирования.")
                    } else {
                        val clipboard = getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Java source · $activeEngine", activeCode))
                        android.widget.Toast.makeText(this@MainActivity, "Исходник скопирован", android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            }
            methodBar.addView(copyButton, LinearLayout.LayoutParams(0, dp(38), 1f))
            content.addView(methodBar, matchWrap())
            val search = EditText(this).apply { hint = "Найти в этом файле"; setSingleLine(true); textSize = 13f; setTextColor(Color.WHITE); setHintTextColor(muted); setPadding(dp(10), dp(8), dp(10), dp(8)); background = rounded(intArrayOf(panel, panel), dp(6).toFloat()) }
            content.addView(search, matchWrap())
            val meta = label("", 10f, muted); content.addView(meta)
            val codeView = TextView(this).apply { textSize = 12f; setTextColor(Color.rgb(220, 229, 220)); setBackgroundColor(Color.rgb(14, 18, 16)); setPadding(dp(10), dp(12), dp(10), dp(18)); typeface = Typeface.MONOSPACE; setTextIsSelectable(true); setLineSpacing(dp(2).toFloat(), 1f) }
            val scroll = ScrollView(this).apply { isFillViewport = false; addView(codeView) }
            content.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(440)))
            methodButton.setOnClickListener {
                    if (activeCode.isBlank()) {
                        showResult("Сначала выбери доступный результат декомпилятора.")
                    } else {
                        val methodPattern = Regex(
                            """(?m)^[ \t]*(?:(?:public|protected|private|static|final|abstract|synchronized|native|strictfp|default)\s+)*(?:[\w$<>.?\[\],]+\s+)+([A-Za-z_$][\w$]*)\s*\([^;{}\n]*\)\s*(?:throws\s+[^{}\n]+)?\s*\{"""
                        )
                        val methods = methodPattern.findAll(activeCode).map { found ->
                            val line = activeCode.substring(0, found.range.first).count { it == '\n' } + 1
                            "${found.groupValues[1]}()  ·  строка $line" to found.range.first
                        }.toMutableList()
                        val className = Regex("""\bclass\s+([A-Za-z_$][\w$]*)""")
                            .find(activeCode)?.groupValues?.get(1)
                        if (!className.isNullOrBlank()) {
                            val constructorPattern = Regex(
                                """(?m)^[ \t]*(?:(?:public|protected|private)\s+)?${Regex.escape(className)}\s*\([^;{}\n]*\)\s*(?:throws\s+[^{}\n]+)?\s*\{"""
                            )
                            constructorPattern.findAll(activeCode).forEach { found ->
                                val line = activeCode.substring(0, found.range.first).count { it == '\n' } + 1
                                methods.add("$className()  ·  конструктор · строка $line" to found.range.first)
                            }
                        }
                        methods.sortBy { it.second }
                        if (methods.isEmpty()) {
                            showResult("Не удалось распознать объявления методов в этом исходнике.")
                        } else {
                            AlertDialog.Builder(this@MainActivity)
                                .setTitle("МЕТОДЫ · ${methods.size}")
                                .setItems(methods.map { it.first }.toTypedArray()) { _, which ->
                                    val offset = methods[which].second
                                    scroll.post {
                                        val layout = codeView.layout
                                        if (layout != null) {
                                            val line = layout.getLineForOffset(offset)
                                            scroll.smoothScrollTo(0, layout.getLineTop(line).coerceAtLeast(0))
                                        }
                                    }
                                }
                                .setNegativeButton("Закрыть", null)
                                .show()
                        }
                    }
                }
            var currentMatch = 0
            val matchBar = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val matchCounter = label("0 / 0", 10f, muted)
            fun navigateMatch(delta: Int) {
                val query = search.text.toString()
                if (query.isBlank() || activeCode.isBlank()) return
                val offsets = Regex(java.util.regex.Pattern.quote(query), RegexOption.IGNORE_CASE)
                    .findAll(activeCode).map { it.range.first }.toList()
                if (offsets.isEmpty()) { matchCounter.text = "0 / 0"; return }
                currentMatch = (currentMatch + delta).mod(offsets.size)
                val offset = offsets[currentMatch]
                scroll.post {
                    val layout = codeView.layout ?: return@post
                    val line = layout.getLineForOffset(offset)
                    scroll.smoothScrollTo(0, layout.getLineTop(line).coerceAtLeast(0))
                }
                matchCounter.text = "${currentMatch + 1} / ${offsets.size}"
            }
            val previousMatch = Button(this).apply {
                text = "↑"; textSize = 12f; isAllCaps = false
                setOnClickListener { navigateMatch(-1) }
            }
            val nextMatch = Button(this).apply {
                text = "↓"; textSize = 12f; isAllCaps = false
                setOnClickListener { navigateMatch(1) }
            }
            matchBar.addView(previousMatch, LinearLayout.LayoutParams(dp(48), dp(36)))
            matchBar.addView(nextMatch, LinearLayout.LayoutParams(dp(48), dp(36)))
            matchBar.addView(matchCounter, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            content.addView(matchBar, matchWrap())
            fun render(engine: String, engineRoot: File) {
                currentMatch = 0
                val candidate = File(engineRoot, relative)
                if (!candidate.isFile) {
                    activeCode = ""
                    activeEngine = engine
                    codeView.text = "Для этого класса нет результата движка $engine."
                    meta.text = "Результат отсутствует"
                    matchCounter.text = "0 / 0"
                    return
                }
                val loaded = RustBridge.nativeReadTextFile(candidate.absolutePath)
                if (loaded.startsWith("[BEBEBE_RUST_READ_ERROR]")) {
                    activeCode = ""
                    activeEngine = engine
                    codeView.text = loaded.removePrefix("[BEBEBE_RUST_READ_ERROR] ")
                    meta.text = "Ошибка чтения"
                    matchCounter.text = "0 / 0"
                    return
                }
                activeCode = loaded
                activeEngine = engine
                val query = search.text.toString()
                codeView.text = highlightJava(activeCode, query)
                val matches = if (query.isBlank()) 0 else
                    Regex(java.util.regex.Pattern.quote(query), RegexOption.IGNORE_CASE).findAll(activeCode).count()
                matchCounter.text = if (matches == 0) "0 / 0" else "1 / $matches"
                meta.text = "$engine · ${activeCode.lines().size} строк · ${activeCode.length} символов · совпадений: $matches"
            }
            engineDirs.filter { it.second.isDirectory }.forEach { (engine, dir) ->
                val tab = Button(this).apply { text = engine; textSize = 10f; isAllCaps = false; setTextColor(Color.rgb(220, 235, 220)); background = rounded(intArrayOf(Color.rgb(35, 46, 37), Color.rgb(27, 35, 29)), dp(6).toFloat()); setPadding(dp(5), 0, dp(5), 0); setOnClickListener { render(engine, dir) } }
                tabs.addView(tab, LinearLayout.LayoutParams(0, dp(38), 1f).apply { marginEnd = dp(4) })
            }
            search.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    val query = s?.toString().orEmpty()
                    currentMatch = 0
                    codeView.text = if (activeCode.isBlank()) codeView.text else highlightJava(activeCode, query)
                    val matches = if (query.isBlank() || activeCode.isBlank()) 0 else Regex(java.util.regex.Pattern.quote(query), RegexOption.IGNORE_CASE).findAll(activeCode).count()
                    matchCounter.text = if (matches == 0) "0 / 0" else "1 / $matches"
                    meta.text = if (activeCode.isBlank()) "Результат отсутствует" else "$activeEngine · совпадений: $matches · ${activeCode.lines().size} строк"
                    if (matches > 0) {
                        val firstOffset = Regex(java.util.regex.Pattern.quote(query), RegexOption.IGNORE_CASE)
                            .find(activeCode)?.range?.first ?: -1
                        if (firstOffset >= 0) {
                            codeView.post {
                                val layout = codeView.layout ?: return@post
                                val line = layout.getLineForOffset(firstOffset)
                                scroll.smoothScrollTo(0, layout.getLineTop(line).coerceAtLeast(0))
                            }
                        }
                    }
                }
                override fun afterTextChanged(s: android.text.Editable?) = Unit
            })
            val dialog = AlertDialog.Builder(this).setTitle(relative.substringAfterLast('/')).setView(content).setPositiveButton("Готово", null).create()
            // Prefer the best available decompilation for this exact class, not merely
            // the existence of the engine output directory. A partially populated BEST
            // directory must not hide a valid CFR/Vineflower/Procyon result.
            val initial = engineDirs.firstOrNull { (_, dir) ->
                dir.isDirectory && File(dir, relative).isFile
            } ?: engineDirs.firstOrNull { it.second.isDirectory }
            if (initial != null) render(initial.first, initial.second)
            dialog.show()
        } catch (e: Exception) { showResult("Не удалось открыть файл: ${e.message}") }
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
                val report = RustBridge.nativeSummarizeDirectorySearch(raw, query)
                if (report.startsWith("[BEBEBE_RUST_SEARCH_ERROR]")) {
                    error(report.removePrefix("[BEBEBE_RUST_SEARCH_ERROR]").trim())
                }
                showResult(report)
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
                val rawResult = RustBridge.nativeAnalyzeDirectory(root.absolutePath)
                val summary = RustBridge.nativeSummarizeDirectoryAnalysis(rawResult)
                if (summary.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(summary.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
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
                val validation = RustBridge.nativeSummarizeDirectoryAnalysis(
                    RustBridge.nativeAnalyzeDirectory(root.absolutePath)
                )
                if (validation.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(validation.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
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
            val rawResult = RustBridge.nativeCompareDirectories(
                first.absolutePath, second.absolutePath, (resultDir ?: filesDir).absolutePath
            )
            val report = RustBridge.nativeSummarizeDirectoryComparison(rawResult)
            if (report.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                error(report.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
            }
            setStatus("Сравнение завершено Rust-ядром")
            showResult(report)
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
                val rawResult = RustBridge.nativeCreateRecoveredProject(root.absolutePath)
                val report = RustBridge.nativeSummarizeRecoveredProject(rawResult)
                if (report.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(report.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
                finishProgress("Gradle-проект создан")
                setStatus("Проект создан Rust-ядром")
                showResult(report)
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
                val rawResult = RustBridge.nativeAnalyzeProtectionDirectory(root.absolutePath)
                val validation = RustBridge.nativeValidateProtectionAnalysis(rawResult)
                if (validation.startsWith("[BEBEBE_RUST_VALIDATION_ERROR]")) {
                    error(validation.removePrefix("[BEBEBE_RUST_VALIDATION_ERROR]").trim())
                }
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
                val summary = RustBridge.nativeSummarizeModuleInventory(nativeResult)
                if (summary.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(summary.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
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
                val rawReport = RustBridge.nativeInspectDll(copy.absolutePath)
                val reportDir = File(filesDir, "bebebe_dll_reports").apply {
                    check(mkdirs() || isDirectory) { "Не удалось создать папку отчётов" }
                }
                val reportFile = File(reportDir, "dll_report_${System.currentTimeMillis()}.json")
                reportFile.writeText(rawReport)
                // Rust validates parser errors and formats the report for the UI.
                val message = RustBridge.nativeSummarizeDllReport(
                    rawReport,
                    queryName(uri)
                )
                if (message.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(message.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
                val reportMessage = "$message\nОтчёт JSON сохранён: ${reportFile.absolutePath}"
                setStatus("Анализ DLL завершён")
                runOnUiThread { showResult(reportMessage) }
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
                val validation = RustBridge.nativeValidateResourceExtraction(nativeResult)
                if (validation.startsWith("[BEBEBE_RUST_VALIDATION_ERROR]")) {
                    error(validation.removePrefix("[BEBEBE_RUST_VALIDATION_ERROR]").trim())
                }
                val extracted = validation.toLongOrNull()
                    ?: error("Rust вернул некорректное количество извлечённых ресурсов")
                val report = RustBridge.nativeSummarizeResourceExtraction(destination.absolutePath, queryName(uri), extracted.toLong())
                if (report.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(report.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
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
                // Rust validates the structured ZIP result and builds the user-facing summary.
                val summary = RustBridge.nativeSummarizeResourceExport(nativeResult)
                if (summary.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(summary.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
                require(nativeZip.isFile && nativeZip.length() > 0L) { "Rust не создал ZIP-файл" }
                val output = contentResolver.openOutputStream(uri)
                    ?: error("Не удалось создать ZIP в выбранном месте")
                output.use { destination ->
                    nativeZip.inputStream().use { input -> input.copyTo(destination) }
                }
                finishProgress("Экспорт ресурсов завершён")
                setStatus("ZIP с ресурсами упакован Rust-ядром и сохранён")
                showResult(summary)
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
                "BEBEBE_X_5.5_results.zip"
            )
        }

        startActivityForResult(intent, CREATE_ZIP)
    }

    /** Build a portable export tree without modifying the working extraction. */
    private fun buildCanonicalExportTree(root: File, staging: File) {
        if (staging.exists()) check(staging.deleteRecursively()) { "Не удалось очистить временный экспорт" }
        check(staging.mkdirs() || staging.isDirectory)
        val engineFolders = listOf(
            "cfr" to "decompiled",
            "vineflower" to "decompiled_vineflower",
            "procyon" to "decompiled_procyon",
            "best" to "decompiled_best"
        )
        engineFolders.forEach { (label, folder) ->
            val source = File(root, folder)
            if (source.isDirectory) {
                source.walkTopDown().filter { it.isFile && it.extension.equals("java", true) }.forEach { file ->
                    val target = File(staging, "sources/$label/${file.relativeTo(source).path}")
                    check(target.parentFile?.mkdirs() == true || target.parentFile?.isDirectory == true)
                    file.copyTo(target, overwrite = true)
                }
            }
        }
        val resourceExtensions = setOf(
            "png", "jpg", "jpeg", "webp", "gif", "bmp", "svg", "xml", "json",
            "properties", "yml", "yaml", "toml", "txt", "cfg", "ini", "lang",
            "mcmeta", "ttf", "otf", "woff", "woff2", "ogg", "wav", "mp3"
        )
        val excludedRoots = setOf("decompiled", "decompiled_vineflower", "decompiled_procyon", "decompiled_best")
        root.walkTopDown().filter { it.isFile }.forEach { file ->
            val relative = file.relativeTo(root)
            val first = relative.invariantSeparatorsPath.substringBefore('/')
            if (first in excludedRoots) return@forEach
            val ext = file.extension.lowercase()
            val folder = when {
                ext == "jar" || ext == "zip" -> "libraries"
                relative.parent == null && ext in setOf("txt", "csv", "json", "html") -> "reports"
                ext in resourceExtensions -> "resources"
                else -> null
            } ?: return@forEach
            val target = File(staging, "$folder/${relative.path}")
            check(target.parentFile?.mkdirs() == true || target.parentFile?.isDirectory == true)
            file.copyTo(target, overwrite = true)
        }
        val nestedArchives = root.walkTopDown().filter {
            it.isFile && (it.extension.equals("jar", true) || it.extension.equals("zip", true))
        }.map { it.relativeTo(root).invariantSeparatorsPath }.toList()
        if (nestedArchives.isNotEmpty()) {
            val libraries = File(staging, "libraries")
            check(libraries.mkdirs() || libraries.isDirectory)
            File(libraries, "NESTED_ARCHIVES.txt").writeText(
                nestedArchives.joinToString("\n", postfix = "\n"), Charsets.UTF_8
            )
        }
        val reports = File(staging, "reports")
        check(reports.mkdirs() || reports.isDirectory)
        listOf("RESULTS_INDEX.txt", "vineflower_layout.txt", "procyon_fallbacks.txt").forEach { name ->
            val source = File(root, name)
            if (source.isFile) source.copyTo(File(reports, name), overwrite = true)
        }
        File(staging, "EXPORT_LAYOUT.txt").writeText(
            "sources/cfr, sources/vineflower, sources/procyon, sources/best — Java outputs with package paths preserved.\n" +
            "resources/ — non-executable resources in original archive-relative paths.\n" +
            "libraries/ — embedded JAR/ZIP files and NESTED_ARCHIVES.txt provenance list.\n" +
            "reports/ — analysis reports and result index.\n" +
            "The original working extraction remains unchanged; decompiler outputs are kept separate.\n",
            Charsets.UTF_8
        )
    }

    private fun writeExport(uri: Uri) {
        Thread {
            val tempZip = File(cacheDir, "bebebe_export_${System.currentTimeMillis()}.zip")
            val staging = File(cacheDir, "bebebe_export_tree_${System.currentTimeMillis()}")
            try {
                val root = resultDir ?: error("Нет папки с результатами")
                setStatus("Подготовка единой структуры экспорта…")
                buildCanonicalExportTree(root, staging)
                setStatus("Rust: создание ZIP…")
                val nativeResult = RustBridge.nativeCreateDirectoryZip(staging.absolutePath, tempZip.absolutePath)
                val summary = RustBridge.nativeSummarizeDirectoryExport(nativeResult)
                if (summary.startsWith("[BEBEBE_RUST_SUMMARY_ERROR]")) {
                    error(summary.removePrefix("[BEBEBE_RUST_SUMMARY_ERROR]").trim())
                }
                require(tempZip.isFile && tempZip.length() > 0L) { "Rust не создал ZIP-файл" }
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
                showResult(summary + "\n\nЕдиная структура: sources/, resources/, libraries/, reports/.")
            } catch (e: Throwable) {
                showResult("Ошибка экспорта Rust: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                tempZip.delete()
                staging.deleteRecursively()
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
