/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import android.view.WindowManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.content.res.Configuration
import java.io.File
import java.text.DateFormat
import java.util.Locale
import java.util.Date


enum class AppFilter { ALL, HIGH, MEDIUM, LOW, SIDELOADED, SPECIAL }
enum class AppSort { SCORE, NAME }

data class MainUiState(
    val navStack: List<Destination> = listOf(Destination.HOME),
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val scanProgress: ScanProgress? = null,
    val reportSeverity: Severity? = null,
    val reportCategory: String? = null,
    val pdfStatusCode: String = "idle",
    val pdfFilePath: String? = null,
    val urlError: Boolean = false,
    // Phase 4: file integrity
    val fileMeta: PickedFileMeta? = null,
    val fileHashing: Boolean = false,
    val fileProgressBytes: Long = 0,
    val fileOutcome: FileHashOutcome? = null,
    val fileInspection: BinaryInspection? = null,
    val fileInspectionUnavailable: Boolean = false,
    val fileStatusCode: String = "idle",
    val expectedHash: String = "",
    // Phase 4: threat lists
    val threatData: ThreatData = ThreatData.BUILT_IN,
    val userAllow: Set<String> = emptySet(),
    val userBlock: Set<String> = emptySet(),
    val pendingImport: ThreatData? = null,
    val pendingImportSummary: String = "",
    val threatStatusCode: String = "idle",
    val threatRejectReason: String = "",
    val newAllowDomain: String = "",
    val newBlockDomain: String = "",
    val domainInputError: Boolean = false,
    val lang: Lang = Lang.BN,
    val report: Report? = null,
    val scanning: Boolean = false,
    val statusCode: String = "idle",
    val input: String = "",
    val verdict: Verdict? = null,
    val checking: Boolean = false,
    val usedNativeEngine: Boolean? = null,
    val history: List<HistoryEntry> = emptyList(),
    val search: String = "",
    val filter: AppFilter = AppFilter.ALL,
    val sort: AppSort = AppSort.SCORE,
    val expandedPkg: String? = null,
    // Phase 6: privacy controls
    // Phase 06.5: Go network analysis
    val netMode: Int = GoEngine.KIND_LIVE,
    val netInput: String = "",
    val netRunning: Boolean = false,
    val netResult: GoResult? = null,
    val netUnavailable: Boolean = false,
    val secureScreen: Boolean = false,
    val dataStatusCode: String = "idle",
    val dataResetNotice: Boolean = false
)

/**
 * Single observable state holder (StateFlow). Survives rotation; language,
 * theme and history are persisted, so process death loses only the last
 * in-memory report, never stored data.
 */
class MainViewModel : ViewModel() {
    private val _state = MutableStateFlow(MainUiState())
    val state: StateFlow<MainUiState> = _state.asStateFlow()

    private var prefsLoaded = false
    private var scanJob: Job? = null
    private var hashJob: Job? = null
    @Volatile private var cancelRequested = false
    @Volatile private var hashCancelRequested = false

    private fun update(block: (MainUiState) -> MainUiState) = _state.update(block)

    fun selectTab(dest: Destination) =
        update { it.copy(navStack = NavLogic.selectTab(it.navStack, dest)) }
    fun push(dest: Destination) =
        update { it.copy(navStack = NavLogic.push(it.navStack, dest)) }
    fun back(): Boolean {
        val next = NavLogic.back(_state.value.navStack) ?: return false
        update { it.copy(navStack = next) }
        return true
    }
    fun setReportSeverity(severity: Severity?) =
        update { it.copy(reportSeverity = severity) }
    fun setReportCategory(category: String?) =
        update { it.copy(reportCategory = category) }
    fun setStatus(code: String) = update { it.copy(statusCode = code) }
    fun setSearch(value: String) = update { it.copy(search = value) }
    fun setFilter(filter: AppFilter) = update { it.copy(filter = filter) }
    fun setSort(sort: AppSort) = update { it.copy(sort = sort) }
    fun setExpanded(pkg: String?) = update { it.copy(expandedPkg = pkg) }
    fun setInput(value: String) = update {
        it.copy(input = value, verdict = null, usedNativeEngine = null, urlError = false)
    }
    fun clearInput() = update {
        it.copy(input = "", verdict = null, usedNativeEngine = null, urlError = false)
    }

    /** Link check runs on a background dispatcher: Rust native engine when
     *  available, Kotlin ScamChecker as graceful fallback. */
    fun checkInput() {
        val text = _state.value.input
        if (text.isBlank()) {
            update { it.copy(urlError = true) }
            return
        }
        if (_state.value.checking) return
        update { it.copy(checking = true) }
        val lists = DomainLists(
            userAllow = _state.value.userAllow + _state.value.threatData.allowedDomains,
            userBlock = _state.value.userBlock,
            threatBlock = if (_state.value.threatData.dataVersion > 0) {
                _state.value.threatData.blockedDomains
            } else emptySet()
        )
        viewModelScope.launch {
            val verdict = withContext(Dispatchers.Default) {
                NativeEngine.analyze(text, lists)
            }
            update {
                it.copy(
                    verdict = verdict,
                    checking = false,
                    usedNativeEngine = NativeEngine.lastUsedNative
                )
            }
        }
    }

    fun setNetMode(mode: Int) =
        update { it.copy(netMode = mode, netResult = null, netUnavailable = false) }
    fun setNetInput(value: String) =
        update { it.copy(netInput = value, netResult = null, netUnavailable = false) }

    /** Go network analysis. Live mode touches the network and therefore
     *  runs only from this explicit button action, on a background
     *  dispatcher; offline paste modes never leave the phone. */
    fun runNetworkCheck() {
        val mode = _state.value.netMode
        val input = _state.value.netInput
        if (input.isBlank() || _state.value.netRunning) return
        update { it.copy(netRunning = true, netResult = null, netUnavailable = false) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                GoEngine.analyze(mode, input)
            }
            update {
                it.copy(
                    netRunning = false,
                    netResult = result,
                    netUnavailable = result == null
                )
            }
        }
    }

    fun loadPrefs(context: Context) {
        if (prefsLoaded) return
        prefsLoaded = true
        // Load the Rust engine off the main thread so the About screen can
        // report its real status; failure simply means Kotlin fallback.
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.ensureLoaded()
            BinaryEngine.ensureLoaded()
            GoEngine.ensureLoaded()
        }
        val prefs = context.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
        val threatStore = ThreatStore(context)
        update {
            it.copy(
                lang = if (prefs.getString("lang", "bn") == "en") Lang.EN else Lang.BN,
                themeMode = migrateThemeMode(
                    prefs.getString("theme_mode", null),
                    if (prefs.contains("dark")) prefs.getBoolean("dark", false) else null
                ),
                history = HistoryStore(context).load(),
                threatData = threatStore.loadThreatData(),
                userAllow = threatStore.loadUserAllow(),
                userBlock = threatStore.loadUserBlock(),
                secureScreen = prefs.getBoolean("secure_screen", false),
                // Loading above may have discarded undecryptable data;
                // surface that honestly instead of hiding it.
                dataResetNotice = DataResetNotice.consume(context)
            )
        }
    }

    fun toggleLang(context: Context) {
        val next = if (_state.value.lang == Lang.BN) Lang.EN else Lang.BN
        update { it.copy(lang = next) }
        context.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().putString("lang", if (next == Lang.EN) "en" else "bn").apply()
    }

    fun setThemeMode(context: Context, mode: ThemeMode) {
        update { it.copy(themeMode = mode) }
        context.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().putString(
                "theme_mode",
                when (mode) {
                    ThemeMode.SYSTEM -> "system"
                    ThemeMode.DARK -> "dark"
                    ThemeMode.LIGHT -> "light"
                }
            ).apply()
    }

    fun setLang(context: Context, lang: Lang) {
        update { it.copy(lang = lang) }
        context.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().putString("lang", if (lang == Lang.EN) "en" else "bn").apply()
    }

    /** Generate the detailed PDF report from the latest scan. */
    fun generatePdf(context: Context, share: Boolean) {
        val report = _state.value.report ?: return
        val appContext = context.applicationContext
        val strings = Strings(_state.value.lang)
        val findings = filterFindings(
            allFindings(report, strings),
            _state.value.reportSeverity, _state.value.reportCategory
        )
        update { it.copy(pdfStatusCode = "working") }
        viewModelScope.launch {
            val file = withContext(Dispatchers.IO) {
                runCatching {
                    writeReportPdf(
                        appContext,
                        reportLines(report, findings, strings, System.currentTimeMillis())
                    )
                }.getOrNull()
            }
            if (file == null) {
                update { it.copy(pdfStatusCode = "failed") }
            } else {
                update { it.copy(pdfStatusCode = "ready", pdfFilePath = file.absolutePath) }
                if (share) {
                    runCatching { shareReport(context, file, strings.reportTitle) }
                }
            }
        }
    }

    fun runScan(context: Context) {
        if (_state.value.scanning) return
        cancelRequested = false
        update {
            it.copy(
                scanning = true, statusCode = "scanning",
                scanProgress = ScanProgress(ScanCategory.PACKAGES)
            )
        }
        val appContext = context.applicationContext
        scanJob = viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    scan(appContext, { cancelRequested }) { progress ->
                        update { it.copy(scanProgress = progress) }
                    }
                }
                val history = HistoryStore(appContext).add(
                    HistoryEntry(
                        timeMillis = result.scannedAtMillis,
                        score = result.score,
                        appCount = result.apps.size,
                        highCount = result.breakdown.highRiskApps,
                        issueCount = result.issues.size
                    )
                )
                update { it.copy(report = result, statusCode = "done", history = history) }
            } catch (e: ScanCancelledException) {
                update { it.copy(statusCode = "cancelled") }
            } catch (e: Exception) {
                if (cancelRequested) update { it.copy(statusCode = "cancelled") }
                else update { it.copy(statusCode = "failed") }
            } finally {
                update { it.copy(scanning = false) }
            }
        }
    }

    fun cancelScan() {
        cancelRequested = true
        scanJob?.cancel()
    }

    fun setExpectedHash(value: String) = update { it.copy(expectedHash = value) }
    fun setNewAllowDomain(value: String) =
        update { it.copy(newAllowDomain = value, domainInputError = false) }
    fun setNewBlockDomain(value: String) =
        update { it.copy(newBlockDomain = value, domainInputError = false) }

    fun addUserDomain(context: Context, allow: Boolean) {
        val raw = if (allow) _state.value.newAllowDomain else _state.value.newBlockDomain
        val domain = ThreatIntel.normalizeDomain(raw)
        if (domain == null) {
            update { it.copy(domainInputError = true) }
            return
        }
        val store = ThreatStore(context)
        if (allow) {
            val next = _state.value.userAllow + domain
            store.saveUserAllow(next)
            update { it.copy(userAllow = next, newAllowDomain = "") }
        } else {
            val next = _state.value.userBlock + domain
            store.saveUserBlock(next)
            update { it.copy(userBlock = next, newBlockDomain = "") }
        }
    }

    fun removeUserDomain(context: Context, allow: Boolean, domain: String) {
        val store = ThreatStore(context)
        if (allow) {
            val next = _state.value.userAllow - domain
            store.saveUserAllow(next)
            update { it.copy(userAllow = next) }
        } else {
            val next = _state.value.userBlock - domain
            store.saveUserBlock(next)
            update { it.copy(userBlock = next) }
        }
    }

    /** Read + validate a picked threat-data file; nothing is applied
     *  until the user confirms the summary in the UI. */
    fun previewThreatImport(context: Context, uri: Uri) {
        val appContext = context.applicationContext
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    // Bounded read: never load more than the cap + 1
                    // byte, so a huge picked file cannot exhaust memory
                    // before the size check runs.
                    val bytes = appContext.contentResolver.openInputStream(uri)
                        ?.use { stream ->
                            ThreatIntel.readBounded(
                                stream, ThreatIntel.MAX_FILE_BYTES + 1
                            )
                        }
                        ?: return@runCatching ThreatImportResult.Rejected("unreadable")
                    if (bytes.size > ThreatIntel.MAX_FILE_BYTES) {
                        return@runCatching ThreatImportResult.Rejected("file_too_large")
                    }
                    ThreatIntel.parseThreatData(
                        String(bytes, Charsets.UTF_8), _state.value.threatData
                    )
                }.getOrElse { ThreatImportResult.Rejected("unreadable") }
            }
            when (result) {
                is ThreatImportResult.Ok -> update {
                    it.copy(
                        pendingImport = result.data,
                        pendingImportSummary = result.summary,
                        threatStatusCode = "pending"
                    )
                }
                is ThreatImportResult.Rejected -> update {
                    it.copy(
                        pendingImport = null,
                        threatStatusCode = "rejected",
                        threatRejectReason = result.reason
                    )
                }
            }
        }
    }

    fun confirmThreatImport(context: Context) {
        val pending = _state.value.pendingImport ?: return
        val appContext = context.applicationContext
        viewModelScope.launch {
            val saved = withContext(Dispatchers.IO) {
                ThreatStore(appContext).saveThreatData(pending)
            }
            if (saved) {
                update {
                    it.copy(
                        threatData = pending, pendingImport = null,
                        threatStatusCode = "imported"
                    )
                }
            } else {
                update {
                    it.copy(
                        pendingImport = null, threatStatusCode = "rejected",
                        threatRejectReason = "save_failed"
                    )
                }
            }
        }
    }

    fun cancelThreatImport() = update {
        it.copy(pendingImport = null, threatStatusCode = "idle")
    }

    /** Hash a picked file by streaming it; progress + cancellation. */
    fun hashPickedFile(context: Context, uri: Uri) {
        if (_state.value.fileHashing) return
        hashCancelRequested = false
        val appContext = context.applicationContext
        val expected = _state.value.expectedHash
        val threatHashes = _state.value.threatData.blockedHashes
        val bengali = _state.value.lang == Lang.BN
        update {
            it.copy(
                fileHashing = true, fileProgressBytes = 0,
                fileOutcome = null, fileInspection = null,
                fileInspectionUnavailable = false,
                fileStatusCode = "hashing"
            )
        }
        hashJob = viewModelScope.launch {
            try {
                val outcome = withContext(Dispatchers.IO) {
                    val meta = queryPickedFileMeta(appContext, uri)
                    update { it.copy(fileMeta = meta) }
                    // Phase 05.5: bounded head/tail windows to the C++
                    // binary engine. Failure only marks inspection
                    // unavailable; hashing below still runs.
                    val inspection = runCatching {
                        inspectPickedFile(appContext, uri, meta)
                    }.getOrNull()
                    update {
                        it.copy(
                            fileInspection = inspection,
                            fileInspectionUnavailable = inspection == null
                        )
                    }
                    val input = appContext.contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException("unreadable")
                    input.use { stream ->
                        var lastUiUpdate = 0L
                        val hashed = FileIntegrity.hashStream(
                            stream,
                            isCancelled = { hashCancelRequested },
                            onProgress = { total ->
                                if (total - lastUiUpdate >= 1024 * 1024) {
                                    lastUiUpdate = total
                                    update { it.copy(fileProgressBytes = total) }
                                }
                            }
                        )
                        if (hashed == null) {
                            null
                        } else {
                            val (hex, bytes) = hashed
                            FileHashOutcome(
                                sha256Hex = hex,
                                bytesHashed = bytes,
                                usedNativeEngine = NativeEngine.available,
                                findings = FileIntegrity.findingsFor(
                                    meta, hex, bytes, expected, threatHashes, bengali
                                ) + (inspection?.let {
                                    BinaryFindings.toSecurityFindings(
                                        it, meta.displayName, bengali
                                    )
                                } ?: emptyList())
                            )
                        }
                    }
                }
                if (outcome == null || hashCancelRequested) {
                    update { it.copy(fileStatusCode = "cancelled") }
                } else {
                    update {
                        it.copy(
                            fileOutcome = outcome,
                            fileProgressBytes = outcome.bytesHashed,
                            fileStatusCode = "done"
                        )
                    }
                }
            } catch (e: Exception) {
                update {
                    it.copy(
                        fileStatusCode = if (hashCancelRequested) "cancelled" else "failed"
                    )
                }
            } finally {
                update { it.copy(fileHashing = false) }
            }
        }
    }

    fun cancelHashing() {
        hashCancelRequested = true
        hashJob?.cancel()
    }

    fun clearHistory(context: Context) {
        HistoryStore(context).clear()
        update { it.copy(history = emptyList(), dataStatusCode = "deleted") }
    }

    fun setSecureScreen(context: Context, enabled: Boolean) {
        update { it.copy(secureScreen = enabled) }
        context.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().putBoolean("secure_screen", enabled).apply()
    }

    fun dismissDataResetNotice() = update { it.copy(dataResetNotice = false) }

    /** Phase 6 user data controls. Each delete is immediate and the UI
     *  state is emptied in the same step, so what the user sees matches
     *  what is stored. */
    fun deleteUserLists(context: Context) {
        ThreatStore(context).clearUserLists()
        update {
            it.copy(
                userAllow = emptySet(), userBlock = emptySet(),
                dataStatusCode = "deleted"
            )
        }
    }

    fun deleteThreatData(context: Context) {
        ThreatStore(context).clearThreatData()
        update {
            it.copy(
                threatData = ThreatData.BUILT_IN, pendingImport = null,
                threatStatusCode = "idle", dataStatusCode = "deleted"
            )
        }
    }

    fun deleteAllData(context: Context) {
        val appContext = context.applicationContext
        HistoryStore(appContext).clear()
        ThreatStore(appContext).clearUserLists()
        ThreatStore(appContext).clearThreatData()
        deleteReportPdfs(appContext)
        appContext.getSharedPreferences("safephone_settings", Context.MODE_PRIVATE)
            .edit().clear().apply()
        // Rotating the key makes any leftover ciphertext unreadable.
        DataKey.delete()
        update {
            MainUiState(
                navStack = it.navStack,
                dataStatusCode = "deleted"
            )
        }
    }
}

/** Copy text marking it sensitive on Android 13+, so the system hides
 *  it from clipboard previews. Used for pasted links/messages (which may
 *  contain OTPs) and file hashes. */
private fun copySensitive(context: Context, label: String, text: String) {
    val clip = ClipData.newPlainText(label, text)
    if (Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
}

/** Read bounded head/tail windows and run the C++ binary inspection. */
private fun inspectPickedFile(
    context: Context, uri: Uri, meta: PickedFileMeta
): BinaryInspection? {
    val head = context.contentResolver.openInputStream(uri)?.use { stream ->
        BinaryWindows.readHead(stream)
    } ?: return null
    var tail = ByteArray(0)
    val size = meta.sizeBytes
    if (size != null && size > head.size) {
        // Seek near the end when the provider allows it; otherwise the
        // tail window simply stays empty and ZIP checks say so honestly.
        tail = runCatching {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                val channel = java.io.FileInputStream(pfd.fileDescriptor).channel
                val tailSize = minOf(
                    BinaryEngine.MAX_TAIL_BYTES.toLong(), size - head.size
                )
                channel.position(size - tailSize)
                BinaryWindows.readTail(
                    java.nio.channels.Channels.newInputStream(channel)
                )
            } ?: ByteArray(0)
        }.getOrDefault(ByteArray(0))
    }
    return BinaryEngine.inspect(
        head, tail, size ?: head.size.toLong(),
        BinaryWindows.extensionOf(meta.displayName)
    )
}

/** Metadata for a SAF-picked document; unknown values stay null. */
private fun queryPickedFileMeta(context: Context, uri: Uri): PickedFileMeta {
    var name = uri.lastPathSegment ?: "file"
    var size: Long? = null
    var modified: Long? = null
    runCatching {
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) name = cursor.getString(nameIdx)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
                val modIdx = cursor.getColumnIndex("last_modified")
                if (modIdx >= 0 && !cursor.isNull(modIdx)) modified = cursor.getLong(modIdx)
            }
        }
    }
    return PickedFileMeta(
        displayName = name,
        sizeBytes = size,
        mimeType = runCatching { context.contentResolver.getType(uri) }.getOrNull(),
        lastModifiedMillis = modified
    )
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val vm = ViewModelProvider(this)[MainViewModel::class.java]
        vm.loadPrefs(this)
        setContent {
            val uiState by vm.state.collectAsStateWithLifecycle()
            // Apply the chosen language to Android string resources.
            val baseConfig = LocalConfiguration.current
            val localizedConfig = remember(uiState.lang, baseConfig) {
                Configuration(baseConfig).apply {
                    setLocale(Locale(if (uiState.lang == Lang.BN) "bn" else "en"))
                }
            }
            CompositionLocalProvider(LocalConfiguration provides localizedConfig) {
                SafePhoneTheme(uiState.themeMode) {
                    Surface(
                        Modifier.fillMaxSize(),
                        color = MaterialTheme.colorScheme.background
                    ) { App(vm) }
                }
            }
        }
    }
}

@Composable
fun App(vm: MainViewModel) {
    val context = LocalContext.current
    val ui by vm.state.collectAsStateWithLifecycle()
    val s = Strings(ui.lang)
    val destination = NavLogic.current(ui.navStack)

    // Optional screenshot/recents protection (Settings toggle, off by
    // default so the user can still send screenshots when they want).
    val activity = context as? Activity
    SideEffect {
        val window = activity?.window
        if (window != null) {
            if (ui.secureScreen) {
                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    fun open(intent: Intent) {
        runCatching { context.startActivity(intent) }
            .onFailure { vm.setStatus("settings_failed") }
    }

    BackHandler(enabled = ui.navStack.size > 1 || ui.expandedPkg != null) {
        if (ui.expandedPkg != null) vm.setExpanded(null) else vm.back()
    }

    val tabs = listOf(
        Triple(Destination.HOME, R.string.nav_home, R.drawable.ic_home),
        Triple(Destination.SCAN, R.string.nav_scan, R.drawable.ic_scan),
        Triple(Destination.APPS, R.string.nav_apps, R.drawable.ic_apps),
        Triple(Destination.URL, R.string.nav_url, R.drawable.ic_link),
        Triple(Destination.REPORTS, R.string.nav_reports, R.drawable.ic_report),
        Triple(Destination.SETTINGS, R.string.nav_settings, R.drawable.ic_settings)
    )

    Scaffold(
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                tabs.forEach { (dest, labelRes, icon) ->
                    val label = stringResource(labelRes)
                    NavigationBarItem(
                        selected = destination == dest,
                        onClick = { vm.selectTab(dest) },
                        icon = { Icon(painterResource(icon), contentDescription = label) },
                        label = { Text(label, fontSize = 10.sp, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = Color.White,
                            selectedTextColor = DesignTokens.AccentText,
                            indicatorColor = DesignTokens.Accent,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    )
                }
            }
        }
    ) { pad ->
        LazyColumn(
            Modifier.fillMaxSize().padding(pad).padding(horizontal = Space.screenPadding),
            contentPadding = PaddingValues(vertical = Space.md),
            verticalArrangement = Arrangement.spacedBy(Space.md)
        ) {
            item { Header(s) }
            when (destination) {
                Destination.HOME -> homeItems(vm, ui, s)
                Destination.SCAN -> scanItems(vm, ui, s, ::open)
                Destination.APPS -> appsItems(vm, ui, s, ::open)
                Destination.URL -> linkItems(vm, ui, s)
                Destination.REPORTS -> reportsItems(vm, ui, s)
                Destination.SETTINGS -> settingsItems(vm, ui, s, ::open)
            }
            item { Spacer(Modifier.height(Space.sm)) }
        }
    }
}

@Composable
private fun Header(s: Strings) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(44.dp).clip(RoundedCornerShape(12.dp)).background(Brand.DeepRed),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                painterResource(R.drawable.ic_shield),
                contentDescription = s.appName,
                tint = Color.White,
                modifier = Modifier.size(26.dp)
            )
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                s.appName,
                style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.semantics { heading() }
            )
            Text(
                s.byDeveloper,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun AssistantCard(s: Strings, lines: List<String>) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
        )
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(s.assistantTitle, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            lines.forEach { Text(it, fontSize = 14.sp) }
            Text(
                s.assistantNote, fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.homeItems(
    vm: MainViewModel, ui: MainUiState, s: Strings
) {
    item { SectionHeader(stringResource(R.string.dashboard_title)) }
    val report = ui.report
    if (report == null) {
        item {
            StateMessage(
                stringResource(R.string.no_scan_yet),
                stringResource(R.string.no_scan_yet_body)
            )
        }
        ui.history.firstOrNull()?.let { last ->
            item {
                BrandCard {
                    Text(stringResource(R.string.last_scan),
                        style = MaterialTheme.typography.titleMedium)
                    Text(s.historyLine(last.score, last.appCount, last.issueCount))
                    Text(
                        s.lastScanLine(last.timeMillis),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    } else {
        item {
            BrandCard {
                Column(
                    Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(Space.sm)
                ) {
                    ScoreRing(report.score, report.breakdown.level, s.scoreTitle)
                    Text(
                        when (report.breakdown.level) {
                            RiskLevel.LOW -> s.scoreGood
                            RiskLevel.MEDIUM -> s.scoreCaution
                            RiskLevel.HIGH -> s.scoreHigh
                        },
                        style = MaterialTheme.typography.titleLarge,
                        color = riskColor(report.breakdown.level)
                    )
                    Text(s.separateScores(report.breakdown.configScore, report.breakdown.appRiskScore))
                    Text(s.deductionLine(report.breakdown.issueDeduction, report.breakdown.appDeduction))
                    Text(s.riskCounts(
                        report.breakdown.highRiskApps,
                        report.breakdown.mediumRiskApps,
                        report.breakdown.lowRiskApps
                    ))
                    Text(s.scannedApps(report.scannedCount))
                    Text(
                        s.systemExcluded(report.systemExcludedCount),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        s.lastScanLine(report.scannedAtMillis),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        item { AssistantCard(s, SecurityAssistant.explainReport(report, ui.lang)) }
        item {
            val counts = severityCounts(allFindings(report, s))
            BrandCard {
                Text(stringResource(R.string.findings_summary),
                    style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                    listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
                        .forEach { sev ->
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                SeverityChip(sev, s.severityText(sev))
                                Text("${counts[sev] ?: 0}",
                                    style = MaterialTheme.typography.titleMedium)
                            }
                        }
                }
            }
        }
    }
    item {
        val context = LocalContext.current
        ShortcutRow(
            stringResource(R.string.quick_scan),
            stringResource(R.string.quick_scan_sub),
            stringResource(R.string.open_action)
        ) {
            vm.push(Destination.SCAN)
            if (!ui.scanning) vm.runScan(context)
        }
    }
    item {
        ShortcutRow(
            stringResource(R.string.url_shortcut),
            stringResource(R.string.url_shortcut_sub),
            stringResource(R.string.open_action)
        ) { vm.push(Destination.URL) }
    }
    item {
        ShortcutRow(
            stringResource(R.string.apps_shortcut),
            stringResource(R.string.apps_shortcut_sub),
            stringResource(R.string.open_action)
        ) { vm.push(Destination.APPS) }
    }
    item { SectionHeader(stringResource(R.string.latest_history)) }
    if (ui.history.isEmpty()) {
        item {
            Text(s.historyEmpty, style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    } else {
        items(ui.history.take(3), key = { it.timeMillis }) { entry ->
            HistoryRow(entry, s)
        }
    }
    item {
        Text(s.offlineNote, style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun HistoryRow(entry: HistoryEntry, s: Strings) {
    BrandCard {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(48.dp).clip(CircleShape)
                    .background(riskColor(RiskEngine.levelFor(100 - entry.score)).copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center
            ) { Text("${entry.score}", fontWeight = FontWeight.Bold) }
            Spacer(Modifier.width(Space.md))
            Column {
                Text(
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                        .format(Date(entry.timeMillis)),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(s.historyLine(entry.score, entry.appCount, entry.issueCount))
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.scanItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    item { SectionHeader(stringResource(R.string.scan_title)) }
    item {
        val context = LocalContext.current
        BrandCard {
            Text(
                when (ui.statusCode) {
                    "scanning" -> s.scanning
                    "done" -> s.scanDone
                    "failed" -> s.scanFailed
                    "cancelled" -> s.scanCancelled
                    "settings_failed" -> s.settingsOpenFailed
                    else -> s.offlineNote
                }
            )
            if (ui.scanning) {
                val fraction = ui.scanProgress?.fraction
                if (fraction != null) {
                    LinearProgressIndicator(
                        progress = { fraction },
                        modifier = Modifier.fillMaxWidth()
                    )
                    ui.scanProgress?.let { p ->
                        Text(s.appsProgressLine(p.done, p.total))
                    }
                } else {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            }
            Text(stringResource(R.string.scan_categories),
                style = MaterialTheme.typography.titleMedium)
            val finishedOk = ui.statusCode == "done" && !ui.scanning
            val failed = ui.statusCode == "failed" && !ui.scanning
            listOf(
                ScanCategory.PACKAGES to R.string.stage_packages,
                ScanCategory.APPS to R.string.stage_apps,
                ScanCategory.SETTINGS to R.string.stage_settings,
                ScanCategory.SCORING to R.string.stage_scoring
            ).forEach { (category, labelRes) ->
                val status = categoryStatus(
                    category, ui.scanProgress, ui.scanning, finishedOk, failed
                )
                Row(
                    Modifier.fillMaxWidth().heightIn(min = Space.touchTarget),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(labelRes), modifier = Modifier.weight(1f))
                    Text(
                        stringResource(
                            when (status) {
                                CategoryStatus.PENDING -> R.string.status_pending
                                CategoryStatus.RUNNING -> R.string.status_running
                                CategoryStatus.DONE -> R.string.status_done
                                CategoryStatus.ERROR -> R.string.status_error
                            }
                        ),
                        color = when (status) {
                            CategoryStatus.DONE -> riskColor(RiskLevel.LOW)
                            CategoryStatus.ERROR -> riskColor(RiskLevel.HIGH)
                            CategoryStatus.RUNNING -> MaterialTheme.colorScheme.primary
                            CategoryStatus.PENDING ->
                                MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            PrimaryAction(
                if (ui.scanning) s.scanning else s.scan,
                onClick = { vm.runScan(context) },
                enabled = !ui.scanning
            )
            if (ui.scanning) {
                SecondaryAction(s.cancelScan, onClick = { vm.cancelScan() },
                    modifier = Modifier.fillMaxWidth())
            }
            Text(s.offlineNote, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    ui.report?.let { report ->
        item { SectionHeader(stringResource(R.string.scan_result)) }
        item {
            BrandCard {
                Column(
                    Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(Space.sm)
                ) {
                    ScoreRing(report.score, report.breakdown.level, s.scoreTitle)
                    Text(s.separateScores(report.breakdown.configScore, report.breakdown.appRiskScore))
                    Text(s.deductionLine(report.breakdown.issueDeduction, report.breakdown.appDeduction))
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                        SecondaryAction(stringResource(R.string.view_apps),
                            onClick = { vm.push(Destination.APPS) })
                        SecondaryAction(stringResource(R.string.view_report),
                            onClick = { vm.push(Destination.REPORTS) })
                    }
                }
            }
        }
        item { AssistantCard(s, SecurityAssistant.explainReport(report, ui.lang)) }
    }
    item { PrivacyDataCard(vm, ui, s) }
    item { SectionHeader(stringResource(R.string.solutions_title)) }
    solutionsItems(vm, ui, s, open)
}

@OptIn(ExperimentalMaterial3Api::class)
private fun androidx.compose.foundation.lazy.LazyListScope.appsItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    item { SectionHeader(stringResource(R.string.apps_shortcut)) }
    val report = ui.report
    if (report == null) {
        item {
            StateMessage(
                stringResource(R.string.no_scan_yet),
                stringResource(R.string.no_scan_yet_body)
            )
        }
        return
    }
    item {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = ui.search,
                onValueChange = { vm.setSearch(it) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(s.searchApps) },
                singleLine = true
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                val filters = listOf(
                    AppFilter.ALL to s.filterAll,
                    AppFilter.HIGH to s.filterHigh,
                    AppFilter.MEDIUM to s.filterMedium,
                    AppFilter.LOW to s.filterLow
                )
                filters.forEach { (filter, label) ->
                    FilterChip(
                        selected = ui.filter == filter,
                        onClick = { vm.setFilter(filter) },
                        label = { Text(label, fontSize = 12.sp) },
                        modifier = Modifier.heightIn(min = Space.touchTarget)
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = ui.filter == AppFilter.SIDELOADED,
                    onClick = { vm.setFilter(AppFilter.SIDELOADED) },
                    label = { Text(s.filterSideloaded, fontSize = 12.sp) },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
                FilterChip(
                    selected = ui.filter == AppFilter.SPECIAL,
                    onClick = { vm.setFilter(AppFilter.SPECIAL) },
                    label = { Text(s.filterSpecial, fontSize = 12.sp) },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
                FilterChip(
                    selected = ui.sort == AppSort.SCORE,
                    onClick = { vm.setSort(AppSort.SCORE) },
                    label = { Text(s.sortByScore, fontSize = 12.sp) },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
                FilterChip(
                    selected = ui.sort == AppSort.NAME,
                    onClick = { vm.setSort(AppSort.NAME) },
                    label = { Text(s.sortByName, fontSize = 12.sp) },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
            }
        }
    }

    val filtered = RiskEngine.filterApps(
        apps = report.apps,
        search = ui.search,
        level = when (ui.filter) {
            AppFilter.HIGH -> RiskLevel.HIGH
            AppFilter.MEDIUM -> RiskLevel.MEDIUM
            AppFilter.LOW -> RiskLevel.LOW
            else -> null
        },
        sideloadedOnly = ui.filter == AppFilter.SIDELOADED,
        specialOnly = ui.filter == AppFilter.SPECIAL,
        sortByName = ui.sort == AppSort.NAME
    )

    if (report.apps.isEmpty()) {
        item { Text(s.noRiskyApps) }
    } else if (filtered.isEmpty()) {
        item { Text(s.noAppsFound) }
    }
    items(filtered, key = { it.pkg }) { app ->
        val expanded = ui.expandedPkg == app.pkg
        Card(
            onClick = { vm.setExpanded(if (expanded) null else app.pkg) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(Modifier.padding(14.dp)) {
                AppIconImage(app.pkg, app.name)
                Spacer(Modifier.width(10.dp))
                Box(
                    Modifier.width(5.dp).heightIn(min = 56.dp)
                        .clip(RoundedCornerShape(3.dp)).background(riskColor(app.level))
                )
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(app.name, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Text(app.pkg, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        "${s.riskLevel(app.level)} • ${s.appScore(app.score)}",
                        fontSize = 13.sp, color = riskColor(app.level), fontWeight = FontWeight.SemiBold
                    )
                    if (!expanded) {
                        app.reasons.firstOrNull { it.points > 0 }?.let {
                            Text(s.reasonText(it), fontSize = 13.sp)
                        }
                    } else {
                        app.reasons.forEach { reason ->
                            FindingCard(FindingMeta.fromAppReason(reason, app.pkg, s), s)
                        }
                        Text(s.installerLine(app.installer), fontSize = 12.sp)
                        Text(s.targetSdkLine(app.targetSdk), fontSize = 12.sp)
                        if (app.signing.available) {
                            Text(
                                s.signingLine(
                                    app.signing.signerCount,
                                    app.signing.fingerprintsSha256.firstOrNull().orEmpty()
                                ),
                                fontSize = 12.sp
                            )
                            app.signing.subjects.firstOrNull()?.let { subject ->
                                Text(subject, fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        } else {
                            Text(s.signingUnavailable, fontSize = 12.sp)
                        }
                        if (app.firstInstallMillis > 0) {
                            val fmt = DateFormat.getDateInstance(DateFormat.MEDIUM)
                            Text(
                                s.versionInstallLine(
                                    app.versionName ?: "?",
                                    fmt.format(Date(app.firstInstallMillis)),
                                    if (app.lastUpdateMillis > 0) {
                                        fmt.format(Date(app.lastUpdateMillis))
                                    } else "?"
                                ),
                                fontSize = 12.sp
                            )
                        }
                        SecurityAssistant.explainApp(app, ui.lang).forEach { line ->
                            Text(line, fontSize = 13.sp)
                        }
                        Button(
                            onClick = {
                                open(
                                    Intent(
                                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        Uri.parse("package:${app.pkg}")
                                    )
                                )
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        ) { Text(s.openAppSettings) }
                    }
                }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.linkItems(vm: MainViewModel, ui: MainUiState, s: Strings) {
    item { SectionHeader(stringResource(R.string.url_title)) }
    item {
        val context = LocalContext.current
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(stringResource(R.string.url_safety_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(
                value = ui.input,
                onValueChange = { vm.setInput(it) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(s.linkInputLabel) },
                minLines = 4,
                isError = ui.urlError,
                supportingText = if (ui.urlError) {
                    { Text(s.urlInputError) }
                } else null
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { vm.checkInput() },
                    enabled = !ui.checking,
                    modifier = Modifier.weight(1f).heightIn(min = 52.dp)
                ) { Text(if (ui.checking) s.checking else s.check, fontSize = 16.sp) }
                OutlinedButton(
                    onClick = { vm.clearInput() },
                    modifier = Modifier.heightIn(min = 52.dp)
                ) { Text(s.clear) }
                OutlinedButton(
                    onClick = {
                        copySensitive(context, "link", ui.input)
                        vm.setStatus("text_copied")
                    },
                    enabled = ui.input.isNotBlank(),
                    modifier = Modifier.heightIn(min = 52.dp)
                ) { Text(s.copyText) }
            }
            if (ui.checking) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(s.checking)
            }
            if (ui.statusCode == "text_copied") {
                Text(s.textCopied, color = riskColor(RiskLevel.LOW))
            }
            ui.verdict?.let { verdict ->
                val color = riskColor(verdict.levelCode)
                Card(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = color.copy(alpha = 0.10f)
                    )
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            when (verdict.levelCode) {
                                RiskLevel.HIGH -> s.verdictHigh
                                RiskLevel.MEDIUM -> s.verdictMedium
                                RiskLevel.LOW -> if (verdict.score == 0) s.verdictLow else s.verdictSome
                            },
                            fontSize = 22.sp, fontWeight = FontWeight.Bold, color = color
                        )
                        Text(s.verdictScore(verdict.score), fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(s.classificationText(verdict.classification), fontSize = 13.sp)
                        if (verdict.hosts.isNotEmpty()) {
                            Text(s.checkedHosts(verdict.hosts.joinToString(", ")), fontSize = 13.sp)
                        }
                        if (verdict.canonicalUrls.isNotEmpty()) {
                            Text(
                                s.canonicalLine(verdict.canonicalUrls.joinToString(", ")),
                                fontSize = 12.sp
                            )
                        }
                        verdict.findings.forEach { finding ->
                            FindingCard(
                                FindingMeta.fromUrlFinding(
                                    finding, bengali = ui.lang == Lang.BN
                                ), s
                            )
                        }
                        Text(s.noSignsNotSafe, fontSize = 12.sp)
                        ui.usedNativeEngine?.let { usedNative ->
                            Text(
                                s.engineUsedLine(usedNative), fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                AssistantCard(s, SecurityAssistant.explainVerdict(verdict, ui.lang))
                BrandCard {
                    Text(s.safeBrowsingTitle,
                        style = MaterialTheme.typography.titleMedium)
                    SecurityAssistant.educationTips(ui.lang).take(3).forEach { tip ->
                        Text("• $tip")
                    }
                }
            }
        }
    }
    item { SectionHeader(stringResource(R.string.network_title)) }
    item {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            val modes = listOf(
                GoEngine.KIND_LIVE to R.string.network_live,
                GoEngine.KIND_CERTIFICATE to R.string.network_cert,
                GoEngine.KIND_HEADERS to R.string.network_headers,
                GoEngine.KIND_DNS_RECORDS to R.string.network_dns
            )
            // Two chips per row: four in one row squeezes the last chip
            // ("DNS records") until its label wraps letter by letter
            // on narrow phones.
            modes.chunked(2).forEach { rowModes ->
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    rowModes.forEach { (mode, labelRes) ->
                        FilterChip(
                            selected = ui.netMode == mode,
                            onClick = { vm.setNetMode(mode) },
                            label = {
                                Text(
                                    stringResource(labelRes),
                                    fontSize = 12.sp,
                                    maxLines = 1
                                )
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                        )
                    }
                }
            }
            Text(
                stringResource(
                    if (ui.netMode == GoEngine.KIND_LIVE) {
                        R.string.network_live_warning
                    } else {
                        R.string.network_offline_note
                    }
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            OutlinedTextField(
                value = ui.netInput,
                onValueChange = { vm.setNetInput(it) },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text(
                        stringResource(
                            when (ui.netMode) {
                                GoEngine.KIND_LIVE -> R.string.network_input_live
                                GoEngine.KIND_CERTIFICATE -> R.string.network_input_cert
                                GoEngine.KIND_HEADERS -> R.string.network_input_headers
                                else -> R.string.network_input_dns
                            }
                        )
                    )
                },
                minLines = if (ui.netMode == GoEngine.KIND_LIVE) 1 else 5
            )
            Button(
                onClick = { vm.runNetworkCheck() },
                enabled = !ui.netRunning && ui.netInput.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
            ) {
                Text(
                    stringResource(
                        if (ui.netRunning) R.string.network_running
                        else R.string.network_run
                    ),
                    fontSize = 16.sp
                )
            }
            if (ui.netRunning) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            if (ui.netUnavailable) {
                Text(
                    stringResource(R.string.network_unavailable),
                    color = riskColor(RiskLevel.HIGH)
                )
            }
            ui.netResult?.let { result ->
                if (!result.ok) {
                    Text(
                        stringResource(R.string.network_error),
                        color = riskColor(RiskLevel.HIGH)
                    )
                    result.error?.let { err ->
                        Text(err, fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else {
                    BrandCard {
                        result.meta.entries.sortedBy { it.key }.forEach { (k, v) ->
                            Text("$k: $v", fontSize = 12.sp)
                        }
                    }
                    result.findings.forEach { finding ->
                        FindingCard(
                            GoFindingText.toSecurityFinding(
                                finding, bengali = ui.lang == Lang.BN
                            ), s
                        )
                    }
                }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.solutionsItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    val report = ui.report
    if (report == null) {
        item { Text(s.scanFirst) }
        return
    }
    if (ui.statusCode == "settings_failed") {
        item { Text(s.settingsOpenFailed, color = Brand.RiskHigh) }
    }
    if (report.issues.isEmpty()) {
        item { Text(s.noIssues) }
    }
    items(report.issues, key = { it.code }) { issue ->
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        s.issueTitle(issue), fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f)
                    )
                    Text(
                        "${s.pointsLine(issue.points)} • " +
                            if (issue.certainty == Certainty.DETECTED) s.detected else s.suspected,
                        fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(s.issueAdvice(issue), fontSize = 14.sp)
                FindingCard(FindingMeta.fromIssue(issue, s), s)
                TextButton(
                    onClick = { open(Intent(issue.action)) },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) { Text(s.openSettings) }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.aboutItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    item {
        Card(Modifier.fillMaxWidth()) {
            Column(
                Modifier.fillMaxWidth().padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Image(
                    painter = painterResource(R.drawable.dark_ibrahim_logo),
                    contentDescription = "DARK IBRAHIM",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.size(120.dp).clip(CircleShape)
                        .border(2.dp, MaterialTheme.colorScheme.primary, CircleShape)
                        .clickable { }
                )
                Text(s.appName, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text(s.versionLine, fontSize = 14.sp)
                Text(s.developerLine, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                TextButton(
                    onClick = { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/Hunter_1B4H14"))) },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) { Text(s.telegramLine, fontSize = 15.sp) }
                Text(s.watermarkLine, fontSize = 13.sp)
                Text(s.copyrightLine, fontSize = 13.sp)
                Text(s.licenseLine, fontSize = 13.sp)
                TextButton(
                    onClick = { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://darkibrahim193-tech.github.io/"))) },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) { Text(s.officialWebsiteLine, fontSize = 14.sp) }
                TextButton(
                    onClick = { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/darkibrahim193-tech"))) },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) { Text(s.officialGithubLine, fontSize = 14.sp) }
            }
        }
    }
    item {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(s.aboutTitle, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                SettingsRow("v", Brand.DeepRedBright, s.versionLine,
                    "SafePhone BD · DARK IBRAHIM", onClick = {})
                Text(s.privacyText, fontSize = 14.sp)
                Text(s.howScoreText, fontSize = 14.sp)
                Text(s.scopeText, fontSize = 14.sp)
                Text(
                    s.engineStatusLine(
                        NativeEngine.available,
                        NativeEngine.nativeVersion,
                        NativeEngine.initMillis,
                        NativeEngine.lastAnalysisMillis
                    ),
                    fontSize = 13.sp
                )
                Text(
                    s.binaryEngineStatusLine(
                        BinaryEngine.available,
                        BinaryEngine.nativeVersion,
                        BinaryEngine.initMillis,
                        BinaryEngine.lastInspectMillis
                    ),
                    fontSize = 13.sp
                )
                Text(
                    s.goEngineStatusLine(
                        GoEngine.available,
                        GoEngine.nativeVersion,
                        GoEngine.initMillis,
                        GoEngine.lastAnalyzeMillis
                    ),
                    fontSize = 13.sp
                )
                Text(s.assistantNote, fontSize = 12.sp)
            }
        }
    }
    item {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(s.educationTitle, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                SecurityAssistant.educationTips(ui.lang).forEach { tip ->
                    Text("• $tip", fontSize = 14.sp)
                }
            }
        }
    }
}

/** One structured security finding (Phase 4 unified shape). */
@Composable
private fun FindingCard(finding: SecurityFinding, s: Strings) {
    val color = severityColor(finding.severity)
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.08f))
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    finding.id,
                    fontSize = 12.sp, fontWeight = FontWeight.Bold, color = color,
                    modifier = Modifier.weight(1f)
                )
                SeverityChip(finding.severity, s.severityText(finding.severity))
                Spacer(Modifier.width(6.dp))
                Text(
                    "${s.sourceText(finding.source)} • ${s.confidenceLine(finding.confidence)}",
                    fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(finding.explanation, fontSize = 14.sp)
            if (finding.evidence.isNotBlank()) {
                Text(
                    finding.evidence, fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text("→ ${finding.recommendedAction}", fontSize = 13.sp)
            if (finding.points > 0) {
                Text(
                    s.pointsLine(finding.points), fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

private fun formatBytes(bytes: Long?): String = when {
    bytes == null -> "?"
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024 * 1024))
}

private fun androidx.compose.foundation.lazy.LazyListScope.fileItems(
    vm: MainViewModel, ui: MainUiState, s: Strings
) {
    item {
        val context = LocalContext.current
        val picker = rememberLauncherForActivityResult(
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            if (uri != null) vm.hashPickedFile(context, uri)
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(s.fileTitle, fontSize = 19.sp, fontWeight = FontWeight.Bold)
            Text(s.fileIntro, fontSize = 14.sp)
            OutlinedTextField(
                value = ui.expectedHash,
                onValueChange = { vm.setExpectedHash(it) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(s.expectedHashLabel) },
                singleLine = true
            )
            Button(
                onClick = { picker.launch(arrayOf("*/*")) },
                enabled = !ui.fileHashing,
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
            ) { Text(if (ui.fileHashing) s.hashing else s.pickFile, fontSize = 16.sp) }
            if (ui.fileHashing) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text(s.hashProgressLine(ui.fileProgressBytes), fontSize = 13.sp)
                OutlinedButton(
                    onClick = { vm.cancelHashing() },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                ) { Text(s.cancelScan) }
            }
            when (ui.fileStatusCode) {
                "cancelled" -> Text(s.hashCancelled, fontSize = 14.sp)
                "failed" -> Text(s.hashFailed, fontSize = 14.sp, color = Brand.RiskHigh)
            }
            ui.fileMeta?.let { meta ->
                Text(
                    s.fileMetaLine(
                        meta.displayName, formatBytes(meta.sizeBytes),
                        meta.mimeType ?: "?"
                    ),
                    fontSize = 13.sp
                )
                meta.lastModifiedMillis?.let { modified ->
                    Text(
                        DateFormat.getDateTimeInstance(
                            DateFormat.MEDIUM, DateFormat.SHORT
                        ).format(Date(modified)),
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            ui.fileOutcome?.let { outcome ->
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("SHA-256", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(outcome.sha256Hex, fontSize = 12.sp)
                        Text(
                            s.hashProgressLine(outcome.bytesHashed), fontSize = 13.sp
                        )
                        Text(s.hashEngineLine(outcome.usedNativeEngine), fontSize = 12.sp)
                        OutlinedButton(
                            onClick = {
                                copySensitive(context, "SHA-256", outcome.sha256Hex)
                                vm.setStatus("hash_copied")
                            },
                            modifier = Modifier.heightIn(min = 48.dp)
                        ) { Text(s.copyHash) }
                        if (ui.statusCode == "hash_copied") {
                            Text(s.hashCopied, fontSize = 13.sp, color = Brand.RiskLow)
                        }
                    }
                }
                ui.fileInspection?.let { inspection ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                stringResource(R.string.binary_inspection),
                                fontSize = 15.sp, fontWeight = FontWeight.Bold
                            )
                            Text(
                                s.detectedTypeLine(
                                    inspection.detectedType,
                                    inspection.confidence
                                ),
                                fontSize = 14.sp
                            )
                            Text(
                                s.signatureLine(inspection.signatureHex),
                                fontSize = 12.sp
                            )
                            inspection.elf?.let { elf ->
                                Text(s.elfLine(elf), fontSize = 12.sp)
                                if (elf.interpreter.isNotBlank()) {
                                    Text(
                                        s.interpreterLine(elf.interpreter),
                                        fontSize = 12.sp
                                    )
                                }
                            }
                            inspection.zip?.let { zip ->
                                Text(s.zipLine(zip), fontSize = 12.sp)
                            }
                            inspection.pe?.let { pe ->
                                Text(s.peLine(pe), fontSize = 12.sp)
                            }
                            Text(s.binaryEngineLine, fontSize = 11.sp)
                        }
                    }
                }
                if (ui.fileInspectionUnavailable) {
                    Text(s.binaryUnavailable, fontSize = 13.sp)
                }
                outcome.findings.forEach { finding -> FindingCard(finding, s) }
                Text(s.unknownHashNote, fontSize = 12.sp)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
private fun androidx.compose.foundation.lazy.LazyListScope.reportsItems(
    vm: MainViewModel, ui: MainUiState, s: Strings
) {
    item { SectionHeader(stringResource(R.string.reports_title)) }
    item {
        val context = LocalContext.current
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(s.historyTitle, style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f))
            if (ui.history.isNotEmpty()) {
                TextButton(
                    onClick = { vm.clearHistory(context) },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                ) { Text(s.clearHistory) }
            }
        }
    }
    if (ui.history.isEmpty()) {
        item {
            Text(s.historyEmpty,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    } else {
        items(ui.history, key = { it.timeMillis }) { entry -> HistoryRow(entry, s) }
    }
    item { SectionHeader(stringResource(R.string.detailed_report)) }
    val report = ui.report
    if (report == null) {
        item {
            StateMessage(
                stringResource(R.string.no_scan_yet),
                stringResource(R.string.no_scan_yet_body)
            )
        }
    } else {
        item {
            val context = LocalContext.current
            BrandCard {
                Text(s.lastScanLine(report.scannedAtMillis))
                Text(s.detailedReportNote, style = MaterialTheme.typography.bodySmall)
                Text(s.pdfNote, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(s.pdfPrivacyNote, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                    SecondaryAction(
                        stringResource(R.string.export_pdf),
                        onClick = { vm.generatePdf(context, share = false) },
                        enabled = ui.pdfStatusCode != "working"
                    )
                    SecondaryAction(
                        stringResource(R.string.share_pdf),
                        onClick = { vm.generatePdf(context, share = true) },
                        enabled = ui.pdfStatusCode != "working"
                    )
                }
                when (ui.pdfStatusCode) {
                    "working" -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    "ready" -> Text(stringResource(R.string.pdf_ready),
                        color = riskColor(RiskLevel.LOW))
                    "failed" -> Text(stringResource(R.string.pdf_failed),
                        color = riskColor(RiskLevel.HIGH))
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(Space.sm)) {
                Text(stringResource(R.string.filter_severity),
                    style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(Space.xs)) {
                    FilterChip(
                        selected = ui.reportSeverity == null,
                        onClick = { vm.setReportSeverity(null) },
                        label = { Text(stringResource(R.string.filter_all_findings)) },
                        modifier = Modifier.heightIn(min = Space.touchTarget)
                    )
                    listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
                        .forEach { sev ->
                            FilterChip(
                                selected = ui.reportSeverity == sev,
                                onClick = { vm.setReportSeverity(sev) },
                                label = { Text(s.severityText(sev)) },
                                modifier = Modifier.heightIn(min = Space.touchTarget)
                            )
                        }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(Space.xs)) {
                    listOf<Pair<String?, Int>>(
                        null to R.string.filter_all_findings,
                        "APP-" to R.string.nav_apps,
                        "DEV-" to R.string.stage_settings,
                        "URL-" to R.string.nav_url
                    ).forEach { (prefix, labelRes) ->
                        FilterChip(
                            selected = ui.reportCategory == prefix,
                            onClick = { vm.setReportCategory(prefix) },
                            label = { Text(stringResource(labelRes)) },
                            modifier = Modifier.heightIn(min = Space.touchTarget)
                        )
                    }
                }
            }
        }
        val findings = filterFindings(
            allFindings(report, s), ui.reportSeverity, ui.reportCategory
        )
        if (findings.isEmpty()) {
            item { Text(s.noAppsFound) }
        }
        items(findings, key = { it.id + it.evidence + it.explanation }) { finding ->
            FindingCard(finding, s)
        }
    }
    item { SectionHeader(stringResource(R.string.file_integrity)) }
    fileItems(vm, ui, s)
}


/** Phase 6: stored-data summary, delete controls with confirmation, and
 *  the optional screenshot-protection toggle. */
@Composable
private fun PrivacyDataCard(vm: MainViewModel, ui: MainUiState, s: Strings) {
    val context = LocalContext.current
    var pendingDelete by remember { mutableStateOf<String?>(null) }
    BrandCard {
        Text(s.privacyDataTitle, style = MaterialTheme.typography.titleMedium)
        Text(s.privacyDataBody, style = MaterialTheme.typography.bodySmall)
        Text(
            s.storedDataLine(
                ui.history.size, ui.userAllow.size, ui.userBlock.size,
                ui.threatData.dataVersion
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (ui.dataResetNotice) {
            Text(
                s.dataResetNotice, style = MaterialTheme.typography.bodySmall,
                color = Brand.RiskHigh
            )
            TextButton(onClick = { vm.dismissDataResetNotice() }) {
                Text(s.deleteCancel)
            }
        }
        if (ui.dataStatusCode == "deleted") {
            Text(
                s.dataDeleted, style = MaterialTheme.typography.bodySmall,
                color = Brand.RiskLow
            )
        }
        Row(
            Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(s.secureScreenTitle, style = MaterialTheme.typography.titleSmall)
                Text(
                    s.secureScreenBody, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(
                checked = ui.secureScreen,
                onCheckedChange = { vm.setSecureScreen(context, it) }
            )
        }
        OutlinedButton(
            onClick = { pendingDelete = "history" },
            modifier = Modifier.fillMaxWidth().heightIn(min = Space.touchTarget)
        ) { Text(s.deleteHistory) }
        OutlinedButton(
            onClick = { pendingDelete = "lists" },
            modifier = Modifier.fillMaxWidth().heightIn(min = Space.touchTarget)
        ) { Text(s.deleteLists) }
        OutlinedButton(
            onClick = { pendingDelete = "threat" },
            modifier = Modifier.fillMaxWidth().heightIn(min = Space.touchTarget)
        ) { Text(s.deleteThreat) }
        OutlinedButton(
            onClick = { pendingDelete = "all" },
            modifier = Modifier.fillMaxWidth().heightIn(min = Space.touchTarget)
        ) { Text(s.deleteAllData, color = Brand.RiskHigh) }
    }
    val pending = pendingDelete
    if (pending != null) {
        val what = when (pending) {
            "history" -> s.deleteHistory
            "lists" -> s.deleteLists
            "threat" -> s.deleteThreat
            else -> s.deleteAllData
        }
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text(s.deleteConfirmTitle) },
            text = { Text(s.deleteConfirmBody(what)) },
            confirmButton = {
                TextButton(onClick = {
                    when (pending) {
                        "history" -> vm.clearHistory(context)
                        "lists" -> vm.deleteUserLists(context)
                        "threat" -> vm.deleteThreatData(context)
                        else -> vm.deleteAllData(context)
                    }
                    pendingDelete = null
                }) { Text(s.deleteConfirm, color = Brand.RiskHigh) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text(s.deleteCancel)
                }
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
private fun androidx.compose.foundation.lazy.LazyListScope.settingsItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    item { SectionHeader(stringResource(R.string.settings_title)) }
    item {
        val context = LocalContext.current
        BrandCard {
            Text(stringResource(R.string.language_title),
                style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                FilterChip(
                    selected = ui.lang == Lang.BN,
                    onClick = { vm.setLang(context, Lang.BN) },
                    label = { Text("বাংলা") },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
                FilterChip(
                    selected = ui.lang == Lang.EN,
                    onClick = { vm.setLang(context, Lang.EN) },
                    label = { Text("English") },
                    modifier = Modifier.heightIn(min = Space.touchTarget)
                )
            }
            Text(stringResource(R.string.theme_title),
                style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(Space.sm)) {
                listOf(
                    ThemeMode.SYSTEM to R.string.theme_system,
                    ThemeMode.DARK to R.string.theme_dark,
                    ThemeMode.LIGHT to R.string.theme_light
                ).forEach { (mode, labelRes) ->
                    FilterChip(
                        selected = ui.themeMode == mode,
                        onClick = { vm.setThemeMode(context, mode) },
                        label = { Text(stringResource(labelRes)) },
                        modifier = Modifier.heightIn(min = Space.touchTarget)
                    )
                }
            }
        }
    }
    item { SectionHeader(stringResource(R.string.solutions_title)) }
    solutionsItems(vm, ui, s, open)
    threatItems(vm, ui, s, open)
    aboutItems(vm, ui, s, open)
}

@OptIn(ExperimentalMaterial3Api::class)
private fun androidx.compose.foundation.lazy.LazyListScope.threatItems(
    vm: MainViewModel, ui: MainUiState, s: Strings, open: (Intent) -> Unit
) {
    item {
        val context = LocalContext.current
        val importer = rememberLauncherForActivityResult(
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            if (uri != null) vm.previewThreatImport(context, uri)
        }
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(s.threatTitle, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                Text(
                    s.threatStatusLine(
                        ui.threatData.dataVersion, ui.threatData.source,
                        ui.threatData.blockedDomains.size,
                        ui.threatData.blockedHashes.size
                    ),
                    fontSize = 13.sp
                )
                Text(s.listPolicyText, fontSize = 12.sp)
                Button(
                    onClick = {
                        importer.launch(arrayOf("application/json", "text/plain", "*/*"))
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                ) { Text(s.importThreat) }
                when (ui.threatStatusCode) {
                    "pending" -> {
                        Text(s.importPendingLine(ui.pendingImportSummary), fontSize = 14.sp)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = { vm.confirmThreatImport(context) },
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                            ) { Text(s.importConfirm) }
                            OutlinedButton(
                                onClick = { vm.cancelThreatImport() },
                                modifier = Modifier.heightIn(min = 48.dp)
                            ) { Text(s.importCancel) }
                        }
                    }
                    "imported" -> Text(s.importDone, fontSize = 14.sp, color = Brand.RiskLow)
                    "rejected" -> Text(
                        s.importRejectedLine(ui.threatRejectReason),
                        fontSize = 14.sp, color = Brand.RiskHigh
                    )
                }
                if (ui.domainInputError) {
                    Text(s.invalidDomain, fontSize = 13.sp, color = Brand.RiskHigh)
                }
                Text(s.userAllowTitle, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = ui.newAllowDomain,
                        onValueChange = { vm.setNewAllowDomain(it) },
                        modifier = Modifier.weight(1f),
                        label = { Text(s.domainInputLabel) },
                        singleLine = true
                    )
                    Button(
                        onClick = { vm.addUserDomain(context, allow = true) },
                        modifier = Modifier.heightIn(min = 52.dp)
                    ) { Text(s.addDomain) }
                }
                if (ui.userAllow.isEmpty()) {
                    Text(s.listEmpty, fontSize = 13.sp)
                } else {
                    ui.userAllow.sorted().forEach { domain ->
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(domain, fontSize = 14.sp, modifier = Modifier.weight(1f))
                            TextButton(
                                onClick = { vm.removeUserDomain(context, true, domain) },
                                modifier = Modifier.heightIn(min = 48.dp)
                            ) { Text(s.removeDomain) }
                        }
                    }
                }
                Text(s.userBlockTitle, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = ui.newBlockDomain,
                        onValueChange = { vm.setNewBlockDomain(it) },
                        modifier = Modifier.weight(1f),
                        label = { Text(s.domainInputLabel) },
                        singleLine = true
                    )
                    Button(
                        onClick = { vm.addUserDomain(context, allow = false) },
                        modifier = Modifier.heightIn(min = 52.dp)
                    ) { Text(s.addDomain) }
                }
                if (ui.userBlock.isEmpty()) {
                    Text(s.listEmpty, fontSize = 13.sp)
                } else {
                    ui.userBlock.sorted().forEach { domain ->
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(domain, fontSize = 14.sp, modifier = Modifier.weight(1f))
                            TextButton(
                                onClick = { vm.removeUserDomain(context, false, domain) },
                                modifier = Modifier.heightIn(min = 48.dp)
                            ) { Text(s.removeDomain) }
                        }
                    }
                }
            }
        }
    }
}
