package org.nexus.p2p.app

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import org.nexus.p2p.security.AppLockPolicy

/**
 * Optional app lock (phase 5B) on top of the device credential
 * (PIN/pattern/password/biometrics, as configured in Android). No new
 * dependency and no Nexus PIN of its own: the system prompt does the work.
 *
 * The enabled flag lives in SharedPreferences and is not a secret; changing
 * it from the UI requires confirming the device credential first. The
 * unlock/background timestamps are process state only, so a cold start
 * always locks. This does not re-key the Vault: it gates the UI, it is not
 * a substitute for the device lock or for Vault encryption.
 */
object AppLock {
    private const val PREFS = "nexus"
    private const val KEY_ENABLED = "app_lock_enabled"

    @Volatile private var unlockedAtElapsed: Long? = null
    @Volatile private var backgroundedAtElapsed: Long? = null
    @Volatile private var lockShowing = false

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, value).apply()
        if (!value) markUnlocked()
    }

    /** True when Android itself has a secure lock (PIN/pattern/password). */
    fun isDeviceSecure(context: Context): Boolean =
        (context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager)?.isDeviceSecure == true

    /** System credential prompt, or null when the device has no secure lock. */
    fun credentialIntent(context: Context, title: String, description: String): Intent? =
        (context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager)
            ?.createConfirmDeviceCredentialIntent(title, description)

    fun shouldLock(context: Context): Boolean = AppLockPolicy.shouldLock(
        enabled(context), unlockedAtElapsed, backgroundedAtElapsed, SystemClock.elapsedRealtime()
    )

    fun markUnlocked() {
        unlockedAtElapsed = SystemClock.elapsedRealtime()
        backgroundedAtElapsed = null
    }

    /** Called when the last Nexus activity stops (app went to background). */
    fun markBackgrounded() {
        backgroundedAtElapsed = SystemClock.elapsedRealtime()
    }

    /**
     * Shows the lock screen at most once: Main/Chat/Settings resuming in
     * sequence (or onCreate + onResume of the same screen) must not stack
     * several lock screens or credential prompts.
     */
    fun showLock(activity: Activity) {
        synchronized(this) {
            if (lockShowing) return
            lockShowing = true
        }
        try {
            activity.startActivity(Intent(activity, LockActivity::class.java))
        } catch (_: Exception) {
            synchronized(this) { lockShowing = false }
        }
    }

    fun lockShown() {
        synchronized(this) { lockShowing = true }
    }

    fun lockDismissed() {
        synchronized(this) { lockShowing = false }
    }
}
