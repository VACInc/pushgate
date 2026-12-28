package org.pushgate.phone

import android.content.Context
import android.provider.Settings

/**
 * Request IDs this phone has already notified about. Tapping or swiping a notification removes it
 * while the request is still pending, and every later copy (a server resend, the pending list sent
 * each time the app opens) would otherwise post and alert again. The request stays in the app.
 */
internal object NotifiedRequestStore {
    private const val PREFS = "pushgate.notified_requests"
    private const val RECORDS = "records"
    private const val BOOT = "boot"

    /**
     * Runs [post] unless this request was already notified, and records it once [post] returns true.
     * Holding the lock throughout stops two delivery paths from both posting. Recording last means
     * an app killed in between costs one repeat, never the only notification.
     */
    @Synchronized
    fun postOnce(
        context: Context,
        challengeId: String,
        lifetimeMillis: Long,
        nowMillis: Long = System.currentTimeMillis(),
        boot: Int = bootCount(context),
        post: () -> Boolean
    ): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // A restart takes every notification off the screen, so nothing counts as notified after it.
        val records = if (prefs.getInt(BOOT, boot) != boot) emptyMap() else {
            SettledRecords.prune(SettledRecords.decode(prefs.getStringSet(RECORDS, emptySet()).orEmpty()), nowMillis)
        }
        if (SettledRecords.contains(records, challengeId, nowMillis)) return false
        if (!post()) return true
        val until = nowMillis + maxOf(lifetimeMillis, SettledRequestStore.RETENTION_MILLIS)
        prefs.edit()
            .putInt(BOOT, boot)
            .putStringSet(RECORDS, SettledRecords.encode(records + (challengeId to until)))
            .commit()
        return true
    }

    @Synchronized
    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()
    }

    private fun bootCount(context: Context): Int =
        Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
}
