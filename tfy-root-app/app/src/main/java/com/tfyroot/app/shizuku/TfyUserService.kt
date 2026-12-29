package com.tfyroot.app.shizuku

import android.content.Context
import com.tfyroot.app.TfyEngine
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shizuku UserService: runs as uid shell (2000) with Seccomp=0, the same
 * context as `adb shell`. It owns the whole TFY root flow and streams progress
 * back to the UI through ITfyCallback.
 */
class TfyUserService(private val context: Context) : ITfyUserService.Stub() {
    @Volatile private var cancelled = false
    private val running = AtomicBoolean(false)
    private val rng = SecureRandom()
    private val devGl = File("/data/local/tmp/gl-home")
    private val tmpDir = File("/data/local/tmp")

    override fun destroy() {
        cancelled = true
    }

    override fun cancel() {
        cancelled = true
    }

    override fun runTfyFlow(callback: ITfyCallback, dryRun: Boolean) {
        if (!running.compareAndSet(false, true)) {
            safeLog(callback, "Ya hay un proceso en ejecución")
            safeComplete(callback, 1)
            return
        }
        cancelled = false
        Thread({ runCatching { flow(callback, dryRun) }.onFailure { e ->
            safeLog(callback, "ERROR: ${e.javaClass.simpleName}: ${e.message}")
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
            try {
                context.assets.open("tfy/$assetName").use { input ->
                    dest.outputStream().use { output -> input.copyTo(output) }
                }
                sh("chmod $mode '${dest.absolutePath}'")
                if (dest.isFile && dest.length() > 0) return
            } catch (t: Throwable) {
                lastError = t
            }
            Thread.sleep(250)
        }
        throw IllegalStateException("No se pudo copiar $assetName: ${lastError?.message}", lastError)
    }

    private fun readText(f: File): String = runCatching { f.readText() }.getOrDefault("")

    private fun waitForLog(file: File, needle: String, timeoutMs: Long, proc: Process? = null): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) return false
            if (readText(file).contains(needle)) return true
            if (proc != null && !proc.isAlive) {
                // give the redirect a moment to flush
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

    private fun flow(cb: ITfyCallback, dryRun: Boolean) {
        var exitCode = 1
        var hold: Process? = null
        try {
            log(cb, "Iniciando TFY Root (uid=${android.os.Process.myUid()})")
            val model = sh("getprop ro.product.model").out.trim()
            val kernel = sh("uname -r").out.trim()
            log(cb, "Dispositivo: model=$model kernel=$kernel")
            if (kernel != TfyEngine.KERNEL_RELEASE) {
                log(cb, "FATAL: kernel '$kernel' no soportado; se requiere ${TfyEngine.KERNEL_RELEASE}")
                safeComplete(cb, 9); return
            }
            if (!model.contains(TfyEngine.MODEL) && !model.contains("TFY-L33CQ")) {
                log(cb, "FATAL: modelo '$model' no coincide con Honor X8 TFY-LX3")
                safeComplete(cb, 9); return
            }
            val (enforcing, ksuLoaded, _) = statusSnapshot()
            log(cb, "Estado inicial: SELinux=${if (enforcing) "Enforcing" else "no-Enforcing"} kernelsu=$ksuLoaded")
            if (enforcing && ksuLoaded && !dryRun) {
                log(cb, "KernelSU ya está cargado en este boot; nada que hacer.")
                safeComplete(cb, 0); return
            }

            // Prepare tools and assets
            if (!devGl.isDirectory && !devGl.mkdirs()) throw IllegalStateException("No se pudo crear ${devGl.absolutePath}")
            sh("chmod 777 '${devGl.absolutePath}'")
            log(cb, "Preparando binarios en ${devGl.absolutePath}...")
            copyAsset("ghostlock-select", File(devGl, "ghostlock-select"), "755")
            copyAsset("x_census_hold3", File(devGl, "x_census_hold3"), "755")
            copyAsset("x_census_hold4", File(devGl, "x_census_hold4"), "755")
            copyAsset("kernelsu.ko", File(tmpDir, "kernelsu.ko"), "644")
            copyAsset("ksud", File(tmpDir, "ksud"), "755")

            // --- Phase 1: census (X + S) ---
            var census: TfyEngine.CensusResult? = null
            for (attempt in 1..3) {
                if (cancelled) throw IllegalStateException("Cancelado")
                log(cb, "[1/3] Censo KASLR (intento $attempt/3)...")
                killHolders()
                Thread.sleep(800)
                prepareRandomFiles()
                val (p, logFile) = startHolder("x_census_hold3", "x-census-census.log", mapOf("HOLD_SEC" to "1800"))
                hold = p
                log(cb, "  holder hold3 pid=${pgrep("x_census_hold3")}")
                val started = waitForLog(logFile, "# HOLD start", 170_000, p)
                if (!started) {
                    log(cb, "  NO HOLD START; reintentando")
                    p.destroy(); hold = null; Thread.sleep(1000); continue
                }
                val text = readText(logFile)
                val res = TfyEngine.analyzeCensus(text)
                p.destroy()
                hold = null
                killHolders()
                if (res != null) {
                    census = res
                    log(cb, "  X=${res.x.toString(16)} S=${res.slide.toString(16)}")
                    break
                } else {
                    val x = TfyEngine.analyzeX(text)
                    val s = TfyEngine.solveSlide(text)
                    log(cb, "  Censo rechazado (X=${x?.toString(16) ?: "?"}, S=${s?.toString(16) ?: "?"})")
                }
                Thread.sleep(800)
            }
            val cen = census ?: run {
                log(cb, "FATAL: no se obtuvo censo válido (X/S)")
                safeComplete(cb, 9); return
            }

            // --- Phase 2: roll craft/V page (hold4 must stay alive) ---
            log(cb, "[2/3] Buscando craft/V page (roll)...")
            var roll: TfyEngine.RollResult? = null
            for (idx in 1..200) {
                if (cancelled) throw IllegalStateException("Cancelado")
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
                    log(cb, "  roll $idx NO HOLD START")
                    p.destroy(); hold = null; continue
                }
                val text = readText(logFile)
                val res = TfyEngine.parseRoll(text, p.isAlive)
                if (res != null) {
                    roll = res
                    log(cb, "  GOOD roll $idx: craft=${res.craft.toString(16)} vphys=${res.vphys.toString(16)} pid=${pgrep("x_census_hold4")}")
                    break
                } else {
                    if (idx <= 5 || idx % 10 == 0) log(cb, "  roll $idx intento fallido")
                    p.destroy(); hold = null
                }
            }
            val r = roll ?: run {
                log(cb, "FATAL: no GOOD roll tras 200 intentos")
                killHolders()
                safeComplete(cb, 9); return
            }
            if (hold == null || !hold.isAlive) {
                log(cb, "FATAL holder not alive")
                safeComplete(cb, 9); return
            }

            // --- Phase 3: profile + GhostLock + late-load ---
            log(cb, "[3/3] Generando perfil y ejecutando GhostLock...")
            val template = readAsset("tfy/tfy-profile-template.bin")
            val profile = TfyEngine.buildProfile(template, cen.slide, cen.x, r.craft, r.vphys)
            val checkW1 = TfyEngine.readKernelU64(profile, "w1_target_raw")
            val checkW2 = TfyEngine.readKernelU64(profile, "w2_cred_raw")
            if (checkW1 == null || checkW2 == null) throw IllegalStateException("Perfil generado inválido")
            if (!TfyEngine.validateProfile(profile, checkW1, checkW2)) {
                throw IllegalStateException("Perfil no supera la validación (12/12)")
            }
            val profileFile = File(devGl, "tfy-profile-select.bin")
            profileFile.writeBytes(profile)
            sh("chmod 644 '${profileFile.absolutePath}'")
            log(cb, "  perfil ${profile.size} bytes w1=${checkW1.toString(16)} w2=${checkW2.toString(16)} (12/12 OK)")
            if (dryRun) {
                log(cb, "DIAGNÓSTICO OK: censo, roll y perfil válidos (sin ejecutar exploit)")
                log(cb, "  X=${cen.x.toString(16)} S=${cen.slide.toString(16)} craft=${r.craft.toString(16)} vphys=${r.vphys.toString(16)}")
                killHolders()
                safeComplete(cb, 0); return
            }
            if (hold == null || !hold.isAlive) {
                log(cb, "FATAL: holder x_census_hold4 murió antes del gate")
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
                log(cb, "  Gate timeout (120s)")
            }
            val gateTail = readText(gateLog).lines().takeLast(12)
            gateTail.forEach { if (it.isNotBlank()) log(cb, "  gate| $it") }
            val rootScriptLog = readText(File(devGl, ".ghostlock_ksu.log"))
            rootScriptLog.lines().takeLast(20).forEach { if (it.isNotBlank()) log(cb, "  root| $it") }

            // Wait for late-load to finish and Enforcing to be restored.
            var success = false
            val deadline = System.currentTimeMillis() + 100_000
            while (System.currentTimeMillis() < deadline) {
                if (cancelled) throw IllegalStateException("Cancelado")
                val (enf, ksu, _) = statusSnapshot()
                if (enf && ksu) {
                    success = true
                    val ksudOk = rootScriptLog.contains("ksud_installed=yes") ||
                        File("/data/adb/ksud").canExecute()
                    log(cb, "Estado final: Enforcing, kernelsu cargado, ksud=${if (ksudOk) "ok" else "revisar"}")
                    break
                }
                Thread.sleep(1000)
            }
            killHolders()
            if (success) {
                log(cb, ">>> ROOT + KERNELSU NEXT LISTOS")
                exitCode = 0
            } else {
                val (enf, ksu, ksud) = statusSnapshot()
                log(cb, "No se alcanzó el estado final (Enforcing=$enf kernelsu=$ksu ksud=$ksud)")
                log(cb, "Revisa .ghostlock_gate_run.log / .ghostlock_ksu.log en ${devGl.absolutePath}")
                exitCode = 4
            }
            safeComplete(cb, exitCode)
        } catch (t: Throwable) {
            log(cb, "ERROR: ${t.javaClass.simpleName}: ${t.message}")
            killHolders()
            safeComplete(cb, 1)
        } finally {
            running.set(false)
        }
    }
}
