package me.weishu.kernelsu.ui.util

import com.topjohnwu.superuser.Shell

/**
 * Returns the raw SELinux status string ("Enforcing", "Permissive", "Disabled", or "Unknown").
 * Safe to call from any thread (IO recommended).
 */
fun getSELinuxStatusRaw(): String {
    // Use the root shell (ksu) first: an untrusted app usually cannot exec
    // /system/bin/sh on modern Android, which made this report Unknown.
    runCatching {
        val stdoutList = ArrayList<String>()
        val stderrList = ArrayList<String>()
        val result = getRootShell().newJob().add("getenforce").to(stdoutList, stderrList).exec()
        val stdout = stdoutList.firstOrNull()?.trim() ?: ""
        if (result.isSuccess) {
            when (stdout) {
                "Enforcing", "Permissive", "Disabled" -> return stdout
            }
        }
        val stderr = stderrList.firstOrNull()?.trim() ?: ""
        if (stderr.endsWith("Permission denied")) return "Enforcing"
    }
    return "Unknown"
}
/**
 * Switches SELinux between enforcing and permissive via root `setenforce`.
 * Returns true when the command succeeded. Safe to call from any thread (IO recommended).
 */
fun setSELinuxEnforcing(enforcing: Boolean): Boolean {
    // setenforce needs root: `Shell.Builder.create().build("sh")` is a non-root fallback shell, so it
    // can read getenforce but cannot switch the mode. Use the cached root shell (ksud/su) instead.
    return try {
        val stdoutList = ArrayList<String>()
        val stderrList = ArrayList<String>()
        val result = getRootShell().newJob()
            .add("setenforce ${if (enforcing) 1 else 0}")
            .to(stdoutList, stderrList)
            .exec()
        result.isSuccess
    } catch (t: Throwable) {
        false
    }
}
