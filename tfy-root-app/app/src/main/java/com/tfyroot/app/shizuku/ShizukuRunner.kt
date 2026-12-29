package com.tfyroot.app.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import com.tfyroot.app.BuildConfig
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean

class ShizukuRunner(private val context: Context) {
    enum class Status { NOT_RUNNING, PERMISSION_REQUIRED, READY }

    private val handler = Handler(Looper.getMainLooper())
    private var onStatusChanged: (() -> Unit)? = null

    private val binderReceived = Shizuku.OnBinderReceivedListener { onStatusChanged?.invoke() }
    private val binderDead = Shizuku.OnBinderDeadListener { onStatusChanged?.invoke() }
    private val permissionResult = Shizuku.OnRequestPermissionResultListener { _, _ ->
        onStatusChanged?.invoke()
    }

    init {
        runCatching {
            Shizuku.addBinderReceivedListenerSticky(binderReceived)
            Shizuku.addBinderDeadListener(binderDead)
            Shizuku.addRequestPermissionResultListener(permissionResult)
        }
    }

    fun setStatusListener(listener: (() -> Unit)?) {
        onStatusChanged = listener
    }

    fun status(): Status = try {
        val uid = Shizuku.getUid()
        if (!Shizuku.pingBinder() || (uid != Process.SHELL_UID && uid != 0)) {
            Status.NOT_RUNNING
        } else if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            Status.PERMISSION_REQUIRED
        } else {
            Status.READY
        }
    } catch (_: Throwable) {
        Status.NOT_RUNNING
    }

    fun requestPermission() {
        runCatching {
            if (Shizuku.pingBinder() && Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                Shizuku.requestPermission(PERMISSION_REQUEST)
            } else {
                onStatusChanged?.invoke()
            }
        }
    }

    /**
     * Binds our Shizuku UserService and runs the whole TFY flow inside it.
     * Callbacks are delivered on the main thread.
     */
    fun runFlow(dryRun: Boolean = false, managerPackages: List<String> = emptyList(), languageTag: String = "en", onLog: (String) -> Unit, onComplete: (Int) -> Unit) {
        if (status() != Status.READY) {
            onComplete(-2)
            return
        }
        val args = Shizuku.UserServiceArgs(
            ComponentName(context.packageName, TfyUserService::class.java.name),
        )
            .daemon(false)
            .processNameSuffix("tfy")
            .debuggable(false)
            .version(BuildConfig.VERSION_CODE)
        val connected = AtomicBoolean(false)
        val finished = AtomicBoolean(false)
        lateinit var connection: ServiceConnection

        fun finish(code: Int) {
            if (finished.compareAndSet(false, true)) {
                handler.post { onComplete(code) }
                runCatching { Shizuku.unbindUserService(args, connection, true) }
            }
        }

        val connectTimeout = Runnable {
            if (!connected.get() && !finished.get()) {
                handler.post { onLog("Shizuku UserService no conectó a tiempo") }
                finish(-3)
            }
        }

        connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                connected.set(true)
                handler.removeCallbacks(connectTimeout)
                val service = ITfyUserService.Stub.asInterface(binder)
                val callback = object : ITfyCallback.Stub() {
                    override fun onLog(line: String) {
                        handler.post { onLog(line) }
                    }

                    override fun onComplete(exitCode: Int) {
                        finish(exitCode)
                    }
                }
                runCatching {
                    service.runTfyFlow(callback, dryRun, managerPackages.toTypedArray(), languageTag)
                }.onFailure { e ->
                    handler.post { onLog("Error iniciando UserService: ${e.message}") }
                    finish(-4)
                }
            }

            override fun onServiceDisconnected(name: ComponentName) {
                handler.removeCallbacks(connectTimeout)
                if (!finished.get()) {
                    handler.post { onLog("Shizuku UserService desconectado") }
                    finish(-5)
                }
            }
        }

        runCatching { Shizuku.bindUserService(args, connection) }
            .onFailure { e ->
                handler.post { onLog("No se pudo enlazar Shizuku UserService: ${e.message}") }
                finish(-6)
            }
        handler.postDelayed(connectTimeout, 5_000L)
    }

    fun close() {
        onStatusChanged = null
        runCatching {
            Shizuku.removeBinderReceivedListener(binderReceived)
            Shizuku.removeBinderDeadListener(binderDead)
            Shizuku.removeRequestPermissionResultListener(permissionResult)
        }
    }

    companion object {
        private const val PERMISSION_REQUEST = 4815
    }
}
