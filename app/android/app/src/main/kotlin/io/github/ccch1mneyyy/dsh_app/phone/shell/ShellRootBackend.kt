package io.github.ccch1mneyyy.dsh_app.phone.shell

import android.content.Context
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

/**
 * The root backend runs the exact same framed protocol as the adb backend, but the host is
 * `su -c "CLASSPATH=… exec /system/bin/app_process /system/bin AndroidShellMain"`. Magisk,
 * KernelSU and APatch all take a single `su -c` command, so the launch shape matches
 * [io.github.ccch1mneyyy.dsh_app.phone.background.RootCommands].
 *
 * There is no separate "running" provider like Shizuku: root availability is a soft check for
 * a `su` binary plus the real [ShellLink.probe] round-trip that must come back with uid 0.
 * The first su call is the one that surfaces the manager's authorization prompt; the caller
 * uses [ShellProtocol.ROOT_RPC_TIMEOUT_MS] so a pending prompt is waited out instead of being
 * misread as a transport failure.
 */
internal class ShellRootBackend(private val context: Context, private val onChanged: () -> Unit) {
    private val guard = Any()
    private var generation = 0L
    private var busy = false
    @Volatile private var channel: ShellLink? = null

    /** Whether a su binary is visible on a common manager path; availability, not authorization. */
    fun suAvailable(): Boolean = SU_PATHS.any { File(it).canExecute() }

    fun status(): Map<String, Any?> = mapOf(
        "available" to suAvailable(),
        "connected" to (channel?.alive() == true),
    )

    fun connect(wanted: () -> Boolean): ShellConnection {
        channel?.takeIf { it.alive() && wanted() }?.let { return ShellConnection(it) }
        val ticket = begin() ?: return ShellConnection(errorCode = "busy")
        var candidate: ShellLink? = null
        var published = false
        return try {
            if (!suAvailable()) return ShellConnection(errorCode = "rootUnavailable")
            if (!valid(ticket) || !wanted()) return ShellConnection(errorCode = "cancelled")
            channel?.close(); channel = null
            val info = context.applicationInfo
            val classpath = (listOf(info.sourceDir) + info.splitSourceDirs.orEmpty()).joinToString(":")
            require(classpath.isNotBlank() && '\u0000' !in classpath)
            val quoted = "'" + classpath.replace("'", "'\\''") + "'"
            val command = "CLASSPATH=$quoted exec /system/bin/app_process /system/bin " +
                AndroidShellMain::class.java.name
            val process = ProcessBuilder("su", "-c", command).start()
            // su and the manager write authorization prompts to stderr: drain it so the
            // pipe never fills, keep nothing (same as RootProcess).
            drainStderr(process)
            candidate = ShellLink.root(
                input = process.inputStream,
                output = process.outputStream,
                alive = { process.isAlive },
                retire = { runCatching { process.destroyForcibly() } },
                rpcTimeoutMs = ShellProtocol.ROOT_RPC_TIMEOUT_MS,
            )
            if (!candidate.probe()) {
                process.destroyForcibly()
                return ShellConnection(errorCode = "rootIdentityMismatch")
            }
            synchronized(guard) {
                if (!valid(ticket) || !wanted()) return ShellConnection(errorCode = "cancelled")
                channel = candidate
                published = true
            }
            ShellConnection(candidate)
        } catch (_: IOException) {
            ShellConnection(errorCode = "connectFailed")
        } catch (_: Exception) {
            ShellConnection(errorCode = "connectFailed")
        } finally {
            if (!published) { candidate?.close() }
            finish(ticket)
            onChanged()
        }
    }

    private fun drainStderr(process: Process) {
        thread(isDaemon = true, name = "dsh-shell-root-stderr") {
            runCatching {
                val buffer = ByteArray(4096)
                while (process.errorStream.read(buffer) >= 0) { }
            }
        }
    }

    private fun begin(): Long? = synchronized(guard) {
        if (busy) null else { busy = true; generation }
    }
    private fun valid(ticket: Long): Boolean = synchronized(guard) { generation == ticket }
    private fun finish(ticket: Long) = synchronized(guard) {
        if (generation == ticket) { busy = false; guard.notifyAll() }
    }

    fun disconnect() {
        val shouldClean = synchronized(guard) {
            ++generation
            channel?.close(); channel = null
            guard.notifyAll()
            if (busy) false else { busy = true; true }
        }
        if (shouldClean) {
            thread(isDaemon = true, name = "dsh-shell-root-stop") {
                synchronized(guard) { busy = false }
                onChanged()
            }
        }
    }

    private companion object {
        val SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/adb/ksu/bin/su",
        )
    }
}
