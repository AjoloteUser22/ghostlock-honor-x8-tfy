package com.tfyroot.app.shizuku

import android.content.Context
import android.content.res.Configuration
import java.util.Locale
import com.tfyroot.app.R
import com.tfyroot.app.TfyEngine
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shizuku UserService: runs as uid shell (2000) with Seccomp=0, the same
 * context as `adb shell` (or uid 0 if Shizuku was started as root). It owns
 * the whole TFY root flow and streams progress back to the UI.
 *
 * Session cache: a successful diagnosis keeps the hold4 process alive and
 * stores boot_id + X/S + craft/vphys + holder pid in
 * /data/local/tmp/gl-home/tfy-session-cache.txt. A later Rootear in the same
 * boot reuses it directly when the holder is still alive.
 */
class TfyUserService(private val context: Context) : ITfyUserService.Stub() {
    @Volatile private var cancelled = false
    private val running = AtomicBoolean(false)
    private val rng = SecureRandom()
    private val devGl = File("/data/local/tmp/gl-home")
    private val tmpDir = File("/data/local/tmp")
    private val cacheFile = File(devGl, "tfy-session-cache.txt")
    @Volatile private var resCtx: Context = context

    /** Match the app's current locale so service logs use the selected language. */
    private fun localizedContext(languageTag: String): Context {
        return runCatching {
            val locale = Locale.forLanguageTag(languageTag.ifBlank { "en" })
            val config = Configuration(context.resources.configuration)
            config.setLocale(locale)
            context.createConfigurationContext(config)
        }.getOrDefault(context)
    }

    override fun destroy() {
        cancelled = true
    }

    override fun cancel() {
        cancelled = true
    }

    override fun runTfyFlow(callback: ITfyCallback, dryRun: Boolean, managerPackages: Array<String>, languageTag: String) {
        if (!running.compareAndSet(false, true)) {
            // Duplicate binding callback while this service is already running:
            // log it but do not complete, otherwise the active flow's UI binding
            // could be finished prematurely.
            safeLog(callback, s(R.string.srv_already_running))
            return
        }
        cancelled = false
        resCtx = localizedContext(languageTag)
        val managers = managerPackages.toList()
        Thread({ runCatching { flow(callback, dryRun, managers) }.onFailure { e ->
            safeLog(callback, s(R.string.srv_error, e.javaClass.simpleName, e.message ?: ""))
            safeComplete(callback, 1)
        } }, "tfy-root-flow").start()
    }

    private fun safeLog(cb: ITfyCallback, line: String) {
        runCatching { cb.onLog(line) }
    }

    private fun safeComplete(cb: ITfyCallback, code: Int) {
        runCatching { cb.onComplete(code) }
    }

    private fun log(cb: ITfyCallback, line: String) {
        safeLog(cb, line)
    }

    private fun s(id: Int, vararg args: Any): String =
        if (args.isEmpty()) resCtx.getString(id) else resCtx.getString(id, *args)

    private data class CmdResult(val code: Int, val out: String)

    private fun sh(command: String, timeoutSec: Long = 30): CmdResult {
        val p = ProcessBuilder("/system/bin/sh", "-c", command)
            .redirectErrorStream(true)
            .start()
        val out = StringBuilder()
        val reader = Thread {
            runCatching {
                p.inputStream.bufferedReader().use { r ->
                    var line: String?
                    while (r.readLine().also { line = it } != null) {
                        synchronized(out) { out.append(line).append('\n') }
                    }
                }
            }
        }
        reader.start()
        val done = p.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!done) p.destroy()
        runCatching { reader.join(1000) }
        val code = if (done) p.exitValue() else -1
        return CmdResult(code, synchronized(out) { out.toString() })
    }

    private fun readAsset(path: String): ByteArray =
        context.assets.open(path).use { it.readBytes() }

    private fun copyAsset(assetName: String, dest: File, mode: String) {
        var lastError: Throwable? = null
        for (attempt in 1..12) {
            val tmp = File(dest.parentFile, ".${dest.name}.tmp")
            try {
                // Write to a temp file and rename over the destination so a
                // currently running executable (holder / ghostlock-select) does
                // not cause ETXTBSY.
                context.assets.open("tfy/$assetName").use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                sh("chmod $mode '${tmp.absolutePath}'")
                if (!tmp.renameTo(dest)) {
                    dest.delete()
                    if (!tmp.renameTo(dest)) throw IllegalStateException("rename failed")
                }
                if (dest.isFile && dest.length() > 0) return
            } catch (t: Throwable) {
                lastError = t
                runCatching { tmp.delete() }
            }
            Thread.sleep(250)
        }
        throw IllegalStateException(s(R.string.srv_cant_copy, assetName, lastError?.message ?: ""), lastError)
    }

    private fun readText(f: File): String = runCatching { f.readText() }.getOrDefault("")

    private fun waitForLog(file: File, needle: String, timeoutMs: Long, proc: Process? = null): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) return false
            if (readText(file).contains(needle)) return true
            if (proc != null && !proc.isAlive) {
                Thread.sleep(150)
                return readText(file).contains(needle)
            }
            Thread.sleep(500)
        }
        return readText(file).contains(needle)
    }

    private fun killHolders() {
        sh("pkill -x x_census_hold3; pkill -x x_census_hold4; true")
    }

    private fun pgrep(name: String): String =
        sh("pgrep -x $name 2>/dev/null | head -1").out.trim().ifEmpty { "?" }

    private fun prepareRandomFiles() {
        val n = 4 + rng.nextInt(45)
        val junk = ByteArray(n * 1024).also { rng.nextBytes(it) }
        val census = ByteArray(16384).also { rng.nextBytes(it) }
        val junkFile = File(devGl, ".junk.tmp")
        val censusFile = File(devGl, "census.data")
        junkFile.delete()
        censusFile.delete()
        junkFile.outputStream().use { it.write(junk) }
        censusFile.outputStream().use { it.write(census) }
        sh("sync")
    }

    private fun startHolder(binary: String, logName: String, env: Map<String, String>): Pair<Process, File> {
        val logFile = File(devGl, logName)
        if (logFile.exists()) logFile.delete()
        val pb = ProcessBuilder(File(devGl, binary).absolutePath)
            .directory(devGl)
            .redirectErrorStream(true)
            .redirectOutput(logFile)
        pb.environment().putAll(env)
        val p = pb.start()
        return p to logFile
    }

    private fun statusSnapshot(): Triple<Boolean, Boolean, Boolean> {
        val enforce = sh("getenforce 2>/dev/null").out.trim()
        val modules = readText(File("/proc/modules"))
        val ksuLoaded = modules.lineSequence().any { it.startsWith("kernelsu ") }
        val ksudOk = File("/data/adb/ksud").canExecute() ||
            File("/data/adb/ksu/bin/ksud").canExecute()
        return Triple(enforce == "Enforcing", ksuLoaded, ksudOk)
    }

    // ---- TFY session cache (diagnosis -> root reuse, same boot only) ----

    private data class SessionCache(
        val bootId: String,
        val x: ULong?,
        val slide: ULong?,
        val craft: ULong?,
        val vphys: ULong?,
        val holderPid: Long?,
    )

    private fun currentBootId(): String =
        sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null").out.trim()

    private fun holderAlive(pid: Long): Boolean =
        pid > 0 && sh("cat /proc/$pid/comm 2>/dev/null").out.trim() == "x_census_hold4"

    private fun liveHolderPid(): Long? =
        pgrep("x_census_hold4").takeIf { it != "?" }?.toLongOrNull()?.takeIf { holderAlive(it) }

    private fun readCache(): SessionCache? {
        if (!cacheFile.isFile) return null
        val map = HashMap<String, String>()
        for (line in readText(cacheFile).lineSequence()) {
            val idx = line.indexOf('=')
            if (idx > 0) map[line.substring(0, idx)] = line.substring(idx + 1)
        }
        val boot = currentBootId()
        if (boot.isEmpty() || map["boot_id"] != boot) {
            cacheFile.delete()
            return null
        }
        fun u64(key: String): ULong? = map[key]?.takeIf { it.isNotEmpty() }?.let {
            runCatching { it.toULong(16) }.getOrNull()
        }
        val x = u64("x")
        val slide = u64("slide")
        var craft = u64("craft")
        var vphys = u64("vphys")
        var pid = map["holder_pid"]?.takeIf { it.isNotEmpty() }?.toLongOrNull()
        if (pid == null || !holderAlive(pid)) {
            craft = null
            vphys = null
            pid = null
        }
        return SessionCache(boot, x, slide, craft, vphys, pid)
    }

    private fun writeCache(x: ULong, slide: ULong, craft: ULong? = null, vphys: ULong? = null, pid: Long? = null) {
        val boot = currentBootId()
        if (boot.isEmpty()) return
        val text = buildString {
            appendLine("boot_id=$boot")
            appendLine("x=${x.toString(16)}")
            appendLine("slide=${slide.toString(16)}")
            if (craft != null && vphys != null && pid != null) {
                appendLine("craft=${craft.toString(16)}")
                appendLine("vphys=${vphys.toString(16)}")
                appendLine("holder_pid=$pid")
            }
        }
        runCatching { cacheFile.writeText(text) }
    }

    private fun clearCache() {
        runCatching { cacheFile.delete() }
    }

    // ---- KernelSU Next manager handling ----

    private fun runningManager(packages: List<String>): String? =
        packages.firstOrNull { sh("pidof '$it' 2>/dev/null").out.trim().isNotEmpty() }

    private fun forceStopManagers(packages: List<String>) {
        for (pkg in packages) {
            sh("am force-stop '$pkg' 2>/dev/null; true")
        }
    }

    private fun flow(cb: ITfyCallback, dryRun: Boolean, managerPackages: List<String>) {
        var exitCode = 1
        var hold: Process? = null
        var holdPid: Long? = null
        try {
            log(cb, s(R.string.srv_start_uid, android.os.Process.myUid()))
            val model = sh("getprop ro.product.model").out.trim()
            val kernel = sh("uname -r").out.trim()
            log(cb, s(R.string.srv_device, model, kernel))
            if (kernel != TfyEngine.KERNEL_RELEASE) {
                log(cb, s(R.string.srv_fatal_kernel, kernel, TfyEngine.KERNEL_RELEASE))
                safeComplete(cb, 9); return
            }
            if (!model.contains(TfyEngine.MODEL) && !model.contains("TFY-L33CQ")) {
                log(cb, s(R.string.srv_fatal_model, model))
                safeComplete(cb, 9); return
            }
            val (enforcing, ksuLoaded, _) = statusSnapshot()
            val enfLabel = s(if (enforcing) R.string.srv_state_enforcing else R.string.srv_state_not_enforcing)
            log(cb, s(R.string.srv_initial_state, enfLabel, ksuLoaded.toString()))

            // The KernelSU manager caches an "unsupported" state if it was open
            // before the module was loaded. Close it before the flow and let the
            // app launch a fresh instance after root completes.
            if (!dryRun) {
                val running = runningManager(managerPackages)
                if (running != null) {
                    log(cb, s(R.string.srv_manager_detected, running))
                    forceStopManagers(managerPackages)
                    Thread.sleep(500)
                } else {
                    log(cb, s(R.string.srv_manager_not_open))
                }
            }

            if (enforcing && ksuLoaded && !dryRun) {
                log(cb, s(R.string.srv_already_rooted))
                killHolders()
                clearCache()
                forceStopManagers(managerPackages)
                log(cb, s(R.string.srv_manager_open_in_3s))
                safeComplete(cb, 0); return
            }

            // Prepare tools and assets
            if (!devGl.isDirectory && !devGl.mkdirs()) throw IllegalStateException(s(R.string.srv_cant_create_dir, devGl.absolutePath))
            sh("chmod 777 '${devGl.absolutePath}'")
            val cache = readCache()
            val livePid = liveHolderPid()
            log(cb, s(R.string.srv_preparing_binaries, devGl.absolutePath))
            copyAsset("ghostlock-select", File(devGl, "ghostlock-select"), "755")
            copyAsset("x_census_hold3", File(devGl, "x_census_hold3"), "755")
            if (livePid != null || cache?.holderPid != null) {
                log(cb, s(R.string.srv_holder_cached, (livePid ?: cache?.holderPid).toString()))
            } else {
                copyAsset("x_census_hold4", File(devGl, "x_census_hold4"), "755")
            }
            copyAsset("kernelsu.ko", File(tmpDir, "kernelsu.ko"), "644")
            copyAsset("ksud", File(tmpDir, "ksud"), "755")

            // --- Phase 1: census (X + S), reusable during the same boot ---
            val cen: TfyEngine.CensusResult
            if (cache?.x != null && cache.slide != null) {
                cen = TfyEngine.CensusResult(cache.x, cache.slide, 0uL)
                log(cb, s(R.string.srv_reuse_xs, cen.x.toString(16), cen.slide.toString(16)))
            } else {
                var census: TfyEngine.CensusResult? = null
                for (attempt in 1..3) {
                    if (cancelled) throw IllegalStateException(s(R.string.srv_cancelled))
                    log(cb, s(R.string.srv_census_attempt, attempt))
                    killHolders()
                    Thread.sleep(800)
                    prepareRandomFiles()
                    val (p, logFile) = startHolder("x_census_hold3", "x-census-census.log", mapOf("HOLD_SEC" to "1800"))
                    hold = p
                    log(cb, s(R.string.srv_hold3_pid, pgrep("x_census_hold3")))
                    val started = waitForLog(logFile, "# HOLD start", 170_000, p)
                    if (!started) {
                        log(cb, s(R.string.srv_no_hold_retry))
                        p.destroy(); hold = null; Thread.sleep(1000); continue
                    }
                    val text = readText(logFile)
                    val res = TfyEngine.analyzeCensus(text)
                    p.destroy()
                    hold = null
                    killHolders()
                    if (res != null) {
                        census = res
                        writeCache(res.x, res.slide)
                        log(cb, s(R.string.srv_census_xs, res.x.toString(16), res.slide.toString(16)))
                        break
                    } else {
                        val x = TfyEngine.analyzeX(text)
                        val slideSolved = TfyEngine.solveSlide(text)
                        log(cb, s(R.string.srv_census_rejected, x?.toString(16) ?: "?", slideSolved?.toString(16) ?: "?"))
                    }
                    Thread.sleep(800)
                }
                val c = census
                if (c == null) {
                    log(cb, s(R.string.srv_fatal_census))
                    safeComplete(cb, 9); return
                }
                cen = c
            }

            // --- Phase 2: roll craft/V page (hold4 must stay alive) ---
            val roll: TfyEngine.RollResult
            if (cache?.craft != null && cache.vphys != null && cache.holderPid != null && holderAlive(cache.holderPid)) {
                roll = TfyEngine.RollResult(cache.craft, cache.vphys)
                holdPid = cache.holderPid
                log(cb, s(R.string.srv_reuse_roll, roll.craft.toString(16), roll.vphys.toString(16), holdPid.toString()))
            } else {
                log(cb, s(R.string.srv_searching_roll))
                var found: TfyEngine.RollResult? = null
                for (idx in 1..200) {
                    if (cancelled) throw IllegalStateException(s(R.string.srv_cancelled))
                    killHolders()
                    Thread.sleep(400)
                    prepareRandomFiles()
                    val (p, logFile) = startHolder(
                        "x_census_hold4", "x-census-roll.log",
                        mapOf("HOLD_SEC" to "3600", "KREG_ITERS" to "0"),
                    )
                    hold = p
                    val started = waitForLog(logFile, "# HOLD start", 25_000, p)
                    if (!started) {
                        log(cb, s(R.string.srv_roll_no_hold, idx))
                        p.destroy(); hold = null; continue
                    }
                    val text = readText(logFile)
                    val res = TfyEngine.parseRoll(text, p.isAlive)
                    if (res != null) {
                        found = res
                        holdPid = pgrep("x_census_hold4").toLongOrNull()
                        writeCache(cen.x, cen.slide, res.craft, res.vphys, holdPid)
                        log(cb, s(R.string.srv_good_roll, idx, res.craft.toString(16), res.vphys.toString(16), holdPid.toString()))
                        break
                    } else {
                        if (idx <= 5 || idx % 10 == 0) log(cb, s(R.string.srv_roll_failed, idx))
                        p.destroy(); hold = null
                    }
                }
                val f = found
                if (f == null) {
                    log(cb, s(R.string.srv_fatal_roll))
                    killHolders(); clearCache()
                    safeComplete(cb, 9); return
                }
                roll = f
            }

            // --- Phase 3: profile + GhostLock + late-load ---
            log(cb, s(R.string.srv_generating_profile))
            val template = readAsset("tfy/tfy-profile-template.bin")
            val profile = TfyEngine.buildProfile(template, cen.slide, cen.x, roll.craft, roll.vphys)
            val checkW1 = TfyEngine.readKernelU64(profile, "w1_target_raw")
            val checkW2 = TfyEngine.readKernelU64(profile, "w2_cred_raw")
            if (checkW1 == null || checkW2 == null) throw IllegalStateException(s(R.string.srv_invalid_profile))
            if (!TfyEngine.validateProfile(profile, checkW1, checkW2)) {
                throw IllegalStateException(s(R.string.srv_profile_validation_failed))
            }
            val profileFile = File(devGl, "tfy-profile-select.bin")
            profileFile.writeBytes(profile)
            sh("chmod 644 '${profileFile.absolutePath}'")
            log(cb, s(R.string.srv_profile_ok, profile.size, checkW1.toString(16), checkW2.toString(16)))

            if (dryRun) {
                val pid = holdPid ?: liveHolderPid()
                log(cb, s(R.string.srv_diag_ok))
                log(cb, s(R.string.srv_diag_values, cen.x.toString(16), cen.slide.toString(16), roll.craft.toString(16), roll.vphys.toString(16)))
                if (pid != null && holderAlive(pid)) {
                    writeCache(cen.x, cen.slide, roll.craft, roll.vphys, pid)
                    log(cb, s(R.string.srv_holder_kept, pid.toString()))
                } else {
                    log(cb, s(R.string.srv_holder_missing_warn))
                }
                safeComplete(cb, 0); return
            }
            if (holdPid == null || !holderAlive(holdPid)) {
                log(cb, s(R.string.srv_fatal_holder_dead))
                clearCache()
                safeComplete(cb, 9); return
            }

            val gateLog = File(devGl, ".ghostlock_gate_run.log")
            listOf(".ghostlock_iomem", ".ghostlock_ksu.log", ".ghostlock_gate_run.log").forEach {
                val f = File(devGl, it); if (f.exists()) f.delete()
            }
            sh("chmod 755 '${File(devGl, "ghostlock-select").absolutePath}'")
            val pb = ProcessBuilder(
                File(devGl, "ghostlock-select").absolutePath,
                "--load-prebuilt-profile", "tfy-profile-select.bin",
            ).directory(devGl)
                .redirectInput(File("/dev/null"))
                .redirectErrorStream(true)
                .redirectOutput(gateLog)
            pb.environment()["GHOSTLOCK_HOME"] = devGl.absolutePath
            val gate = pb.start()
            val finished = gate.waitFor(120, TimeUnit.SECONDS)
            if (!finished) {
                gate.destroy()
                log(cb, s(R.string.srv_gate_timeout))
            }
            val gateTail = readText(gateLog).lines().takeLast(12)
            gateTail.forEach { if (it.isNotBlank()) log(cb, "  gate| $it") }
            val rootScriptLog = readText(File(devGl, ".ghostlock_ksu.log"))
            rootScriptLog.lines().takeLast(20).forEach { if (it.isNotBlank()) log(cb, "  root| $it") }

            // Wait for late-load to finish and Enforcing to be restored.
            var success = false
            val deadline = System.currentTimeMillis() + 100_000
            while (System.currentTimeMillis() < deadline) {
                if (cancelled) throw IllegalStateException(s(R.string.srv_cancelled))
                val (enf, ksu, _) = statusSnapshot()
                if (enf && ksu) {
                    success = true
                    val ksudOk = rootScriptLog.contains("ksud_installed=yes") ||
                        File("/data/adb/ksud").canExecute()
                    log(cb, s(R.string.srv_final_state_ok, s(if (ksudOk) R.string.srv_ksud_ok else R.string.srv_ksud_review)))
                    break
                }
                Thread.sleep(1000)
            }
            killHolders()
            if (success) {
                clearCache()
                forceStopManagers(managerPackages)
                log(cb, s(R.string.srv_manager_open_in_3s))
                log(cb, s(R.string.srv_root_ready))
                exitCode = 0
            } else {
                clearCache()
                val (enf, ksu, ksud) = statusSnapshot()
                log(cb, s(R.string.srv_final_failed, enf.toString(), ksu.toString(), ksud.toString()))
                log(cb, s(R.string.srv_check_logs, devGl.absolutePath))
                exitCode = 4
            }
            safeComplete(cb, exitCode)
        } catch (t: Throwable) {
            log(cb, s(R.string.srv_error, t.javaClass.simpleName, t.message ?: ""))
            killHolders()
            clearCache()
            safeComplete(cb, 1)
        } finally {
            running.set(false)
        }
    }
}
