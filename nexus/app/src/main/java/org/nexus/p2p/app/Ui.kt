package org.nexus.p2p.app

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import org.nexus.p2p.NexusApplication

internal val Activity.nexus: NexusApplication get() = application as NexusApplication

internal fun Context.dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

internal fun Context.column(): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(dp(16), dp(12), dp(16), dp(12))
}

internal fun Context.row(): LinearLayout = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }

internal fun Context.label(text: String, sizeSp: Float = 14f): TextView = TextView(this).apply {
    this.text = text
    textSize = sizeSp
    setPadding(0, dp(6), 0, dp(2))
}

internal fun Context.button(text: String, onClick: () -> Unit): Button = Button(this).apply {
    this.text = text
    isAllCaps = false
    setOnClickListener { onClick() }
}

internal fun Context.input(hint: String, value: String = "", lines: Int = 1): EditText = EditText(this).apply {
    this.hint = hint
    setText(value)
    if (lines > 1) { minLines = lines; gravity = android.view.Gravity.TOP }
}

internal fun Context.toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

internal fun Context.copyToClipboard(label: String, text: String) {
    (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText(label, text))
    toast("Copiado")
}

internal fun Activity.share(text: String) {
    startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"; putExtra(Intent.EXTRA_TEXT, text)
    }, "Compartir"))
}

internal fun Activity.clipboardText(): String {
    val clip = (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
    return clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString() ?: ""
}

internal fun Activity.ask(title: String, view: View, positive: String, onOk: () -> Unit) {
    AlertDialog.Builder(this).setTitle(title).setView(view)
        .setPositiveButton(positive) { _, _ -> onOk() }.setNegativeButton("Cancelar", null).show()
}

/** Keeps content clear of system bars and the keyboard (targetSdk 35 draws edge to edge). */
@Suppress("DEPRECATION")
internal fun View.applySystemInsets() {
    setOnApplyWindowInsetsListener { v, insets ->
        if (Build.VERSION.SDK_INT >= 30) {
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
            v.setPadding(i.left, i.top, i.right, i.bottom)
        } else {
            v.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
        }
        insets
    }
}
