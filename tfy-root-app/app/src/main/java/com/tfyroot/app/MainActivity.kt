package com.tfyroot.app

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.tfyroot.app.BuildConfig
import com.tfyroot.app.shizuku.ShizukuRunner
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var shizuku: ShizukuRunner
    private var shizukuStatus by mutableStateOf(ShizukuRunner.Status.NOT_RUNNING)
    private var running by mutableStateOf(false)
    private var resultText by mutableStateOf<String?>(null)
    private var resultOk by mutableStateOf(false)
    private var rooted by mutableStateOf(false)
    private var managerPackages: List<String> = emptyList()
    private val logs = mutableStateListOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        rooted = isRootedForCurrentBoot()
        managerPackages = findManagerPackages()
        shizuku = ShizukuRunner(applicationContext)
        shizuku.setStatusListener {
            runOnUiThread { refreshShizuku() }
        }
        setContent {
            TfyTheme {
                TfyScreen(
                    status = shizukuStatus,
                    rooted = rooted,
                    running = running,
                    logs = logs,
                    resultText = resultText,
                    resultOk = resultOk,
                    onOpenShizuku = ::openShizuku,
                    onOpenKernelSU = ::openKernelSU,
                    onRequestPermission = { shizuku.requestPermission() },
                    onRoot = { startRoot(false) },
                    onDiagnose = { startRoot(true) },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        rooted = isRootedForCurrentBoot()
        managerPackages = findManagerPackages()
        refreshShizuku()
    }

    override fun onDestroy() {
        shizuku.close()
        super.onDestroy()
    }

    private fun refreshShizuku() {
        shizukuStatus = shizuku.status()
    }

    private fun openShizuku() {
        runCatching {
            val intent = packageManager.getLaunchIntentForPackage("moe.shizuku.privileged.api")
            if (intent != null) startActivity(intent)
        }
    }

    /**
     * Find installed KernelSU Next managers, including the Spoofed build whose
     * package name is randomized (e.g. kqvdie.zeykvw.hpbcyd in v3.4.2) but whose
     * launcher label is still "KernelSU-Next".
     */
    private fun findManagerPackages(): List<String> {
        val found = LinkedHashSet<String>()
        val pm = packageManager
        // Known package ids first (Main and the v3.4.2 Spoofed build).
        for (pkg in listOf("com.rifsxd.ksunext", "kqvdie.zeykvw.hpbcyd")) {
            runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull()?.let { found.add(pkg) }
        }
        runCatching {
            for (app in pm.getInstalledApplications(PackageManager.GET_META_DATA)) {
                val label = runCatching { app.loadLabel(pm).toString().trim() }.getOrNull() ?: continue
                if (label.equals("KernelSU-Next", true) ||
                    label.equals("KernelSU Next", true) ||
                    label.equals("KernelSU", true)
                ) {
                    found.add(app.packageName)
                }
            }
        }
        return found.toList()
    }

    private fun preferredManagerPackage(): String? {
        val fallback = findManagerPackages().ifEmpty { managerPackages }
        // Prefer a Spoofed build when installed; otherwise the Main package.
        return fallback.firstOrNull { it != "com.rifsxd.ksunext" } ?: fallback.firstOrNull()
    }

    private fun openKernelSU() {
        runCatching {
            val pkg = preferredManagerPackage()
            val intent = if (pkg != null) packageManager.getLaunchIntentForPackage(pkg) else null
            if (intent != null) startActivity(intent)
        }
    }

    private fun currentBootId(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrNull()?.takeIf { it.isNotEmpty() }

    /** Root flag is tied to the current boot_id; a reboot invalidates it. */
    private fun isRootedForCurrentBoot(): Boolean {
        val prefs = getSharedPreferences(ROOT_PREFS, MODE_PRIVATE)
        val saved = prefs.getString(KEY_ROOT_BOOT_ID, null)
        val current = currentBootId()
        val valid = current != null && saved == current
        if (!valid && saved != null) {
            prefs.edit().remove(KEY_ROOT_BOOT_ID).apply()
        }
        return valid
    }

    private fun markRootedForCurrentBoot() {
        val current = currentBootId() ?: return
        getSharedPreferences(ROOT_PREFS, MODE_PRIVATE)
            .edit()
            .putString(KEY_ROOT_BOOT_ID, current)
            .apply()
        rooted = true
    }

    private fun startRoot(dryRun: Boolean) {
        if (running) return
        running = true
        resultText = null
        logs.clear()
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        logs.add(getString(if (dryRun) R.string.log_connecting_diag else R.string.log_connecting))
        val languageTag = resources.configuration.locales[0].toLanguageTag()
        shizuku.runFlow(
            dryRun = dryRun,
            managerPackages = managerPackages,
            languageTag = languageTag,
            onLog = { line -> logs.add(line) },
            onComplete = { code ->
                running = false
                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                resultOk = code == 0
                if (code == 0 && !dryRun) {
                    markRootedForCurrentBoot()
                    // KernelSU Next manager was force-stopped before/after root;
                    // open a fresh instance once the module is active.
                    Handler(Looper.getMainLooper()).postDelayed({ openKernelSU() }, 3000L)
                }
                resultText = when {
                    dryRun && code == 0 -> getString(R.string.result_diag_ok)
                    code == 0 -> getString(R.string.result_root_ok)
                    code == 9 -> getString(R.string.result_stopped_bad_device)
                    code == 4 -> getString(R.string.result_final_failed)
                    code == -2 -> getString(R.string.result_shizuku_not_ready)
                    code == -3 -> getString(R.string.result_service_not_connected)
                    else -> getString(R.string.result_failed_code, code)
                }
                refreshShizuku()
            },
        )
    }

    companion object {
        private const val ROOT_PREFS = "tfy_root_state"
        private const val KEY_ROOT_BOOT_ID = "rooted_boot_id"
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun TfyTheme(content: @Composable () -> Unit) {
    val colors = darkColorScheme(
        primary = Color(0xFFB8F2C9),
        onPrimary = Color(0xFF003919),
        primaryContainer = Color(0xFF00522A),
        onPrimaryContainer = Color(0xFFD6FFE0),
        secondary = Color(0xFFFFD8E4),
        onSecondary = Color(0xFF5C1138),
        secondaryContainer = Color(0xFF7A294F),
        onSecondaryContainer = Color(0xFFFFD8E4),
        tertiary = Color(0xFFBFE9FF),
        onTertiary = Color(0xFF003545),
        background = Color(0xFF0E1510),
        onBackground = Color(0xFFDFE5DC),
        surface = Color(0xFF0E1510),
        onSurface = Color(0xFFDFE5DC),
        surfaceVariant = Color(0xFF3F4941),
        onSurfaceVariant = Color(0xFFBFC9BF),
        error = Color(0xFFFFB4AB),
    )
    MaterialExpressiveTheme(
        colorScheme = colors,
        motionScheme = MotionScheme.expressive(),
    ) {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            content()
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun TfyScreen(
    status: ShizukuRunner.Status,
    rooted: Boolean,
    running: Boolean,
    logs: List<String>,
    resultText: String?,
    resultOk: Boolean,
    onOpenShizuku: () -> Unit,
    onOpenKernelSU: () -> Unit,
    onRequestPermission: () -> Unit,
    onRoot: () -> Unit,
    onDiagnose: () -> Unit,
) {
    val context = LocalContext.current
    val model = remember { Build.MODEL ?: "?" }
    val kernel = remember { System.getProperty("os.version") ?: "?" }
    val selinux = remember {
        runCatching {
            val p = ProcessBuilder("/system/bin/getenforce").redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText().trim()
            p.waitFor()
            if (out == "Enforcing" || out == "Permissive") out else "—"
        }.getOrDefault("?")
    }
    val compatible = kernel == TfyEngine.KERNEL_RELEASE &&
        (model.contains(TfyEngine.MODEL) || model.contains("TFY-L33CQ"))
    val logScroll = rememberScrollState()
    LaunchedEffect(logs.size) {
        if (logs.isNotEmpty()) logScroll.animateScrollTo(logScroll.maxValue)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF0E1510), Color(0xFF111C16), Color(0xFF0E1510)),
                ),
            )
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(RoundedCornerShape(20.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.size(30.dp),
                )
            }
            Spacer(Modifier.width(14.dp))
            Column {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text(
                    stringResource(R.string.subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)),
        ) {
            Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                InfoRow(stringResource(R.string.label_model), model, compatible)
                InfoRow(stringResource(R.string.label_kernel), kernel, kernel == TfyEngine.KERNEL_RELEASE)
                if (rooted) {
                    InfoRow(stringResource(R.string.label_root), stringResource(R.string.root_active_boot), true)
                } else {
                    InfoRow(stringResource(R.string.label_selinux), selinux, selinux == "Enforcing")
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.label_shizuku), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        val (label, ok) = when (status) {
                            ShizukuRunner.Status.READY -> stringResource(R.string.status_ready) to true
                            ShizukuRunner.Status.PERMISSION_REQUIRED -> stringResource(R.string.status_no_permission) to false
                            ShizukuRunner.Status.NOT_RUNNING -> stringResource(R.string.status_stopped) to false
                        }
                        Text(
                            label,
                            color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        if (!compatible) {
            WarningCard(stringResource(R.string.warning_unsupported_device))
        }

        when {
            rooted && !running -> {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF0B3B20)),
                ) {
                    Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(30.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                stringResource(R.string.rooted_title),
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        Text(
                            stringResource(R.string.rooted_message),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Button(
                    onClick = onOpenKernelSU,
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                    shape = RoundedCornerShape(24.dp),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, null)
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.open_kernelsu_next), fontWeight = FontWeight.SemiBold)
                }
            }

            running -> {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(32.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer)
                        .padding(vertical = 18.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    LoadingIndicator(
                        modifier = Modifier.size(28.dp),
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                    Spacer(Modifier.width(14.dp))
                    Text(
                        stringResource(R.string.processing_keep_open),
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }

            status == ShizukuRunner.Status.NOT_RUNNING -> {
                Button(
                    onClick = onOpenShizuku,
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                    shape = RoundedCornerShape(24.dp),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, null)
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.open_shizuku_wireless), fontWeight = FontWeight.SemiBold)
                }
                Text(
                    stringResource(R.string.reboot_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            status == ShizukuRunner.Status.PERMISSION_REQUIRED -> {
                Button(
                    onClick = onRequestPermission,
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                    shape = RoundedCornerShape(24.dp),
                ) {
                    Icon(Icons.Rounded.Lock, null)
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.grant_shizuku_permission), fontWeight = FontWeight.SemiBold)
                }
            }

            else -> {
                Button(
                    onClick = onRoot,
                    enabled = compatible && !running,
                    modifier = Modifier.fillMaxWidth().height(72.dp),
                    shape = RoundedCornerShape(28.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary,
                    ),
                ) {
                    Icon(Icons.Rounded.PlayArrow, null, modifier = Modifier.size(30.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.root_this_boot), fontSize = 20.sp, fontWeight = FontWeight.Bold)
                }
            }
        }

        if (resultText != null && !running) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (resultOk) Color(0xFF0B3B20) else Color(0xFF4A1717),
                ),
            ) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        if (resultOk) Icons.Rounded.CheckCircle else Icons.Rounded.Error,
                        null,
                        tint = if (resultOk) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(resultText, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        if (logs.isNotEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF0A100C)),
            ) {
                Column(Modifier.padding(14.dp)) {
                    Text(
                        stringResource(R.string.log_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.height(8.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp)
                            .verticalScroll(logScroll),
                    ) {
                        logs.forEach { line ->
                            Text(
                                line,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                                color = Color(0xFFC7F5D3),
                            )
                        }
                    }
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilledTonalButton(
                onClick = {},
                enabled = false,
                shape = RoundedCornerShape(20.dp),
            ) { Text(stringResource(R.string.version_footer, BuildConfig.VERSION_NAME)) }
            if (!rooted) {
                OutlinedButton(
                    onClick = onOpenShizuku,
                    shape = RoundedCornerShape(20.dp),
                ) {
                    Text(stringResource(R.string.label_shizuku))
                }
                if (BuildConfig.DEBUG) {
                    OutlinedButton(
                        onClick = onDiagnose,
                        enabled = status == ShizukuRunner.Status.READY && !running,
                        shape = RoundedCornerShape(20.dp),
                    ) {
                        Text(stringResource(R.string.diagnostic_button))
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String, ok: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(
            value,
            color = when {
                value == "—" || value == "?" -> MaterialTheme.colorScheme.onSurfaceVariant
                ok -> MaterialTheme.colorScheme.primary
                else -> MaterialTheme.colorScheme.error
            },
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun WarningCard(text: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF4A2A00)),
    ) {
        Text(text, modifier = Modifier.padding(14.dp), color = Color(0xFFFFDDB0))
    }
}
