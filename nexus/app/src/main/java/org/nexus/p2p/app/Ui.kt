package org.nexus.p2p.app

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.View
import android.view.WindowManager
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

/** Fase 5A: sin capturas i sin contenido en la miniatura de recientes. */
internal fun Activity.secureWindow() {
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
}

/** Los dialogos tienen su propia ventana: FLAG_SECURE en la activity no basta. */
internal fun AlertDialog.Builder.showSecure(): AlertDialog {
    val dialog = create()
    dialog.window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    dialog.show()
    return dialog
}

/** Campo de contraseña / frase de recuperacion: enmascarado, sin sugerencias, sin autofill, no se guarda en el estado de la vista. */
@SuppressLint("WrongConstant")
internal fun Context.passwordInput(hint: String): EditText = EditText(this).apply {
    this.hint = hint
    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
        InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    androidx.core.view.ViewCompat.setImportantForAutofill(this, 2)
    isSaveEnabled = false
}

/** Interruptor esplicito de enseñar/ocultar para un campo [passwordInput]. */
internal fun Context.passwordToggle(field: EditText): Button {
    lateinit var toggle: Button
    toggle = button("Mostrar") {
        val shown = field.transformationMethod == null
        field.transformationMethod = if (shown) PasswordTransformationMethod.getInstance() else null
        toggle.text = if (shown) "Mostrar" else "Ocultar"
        field.setSelection(field.text.length)
    }
    return toggle
}

internal fun Context.toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

internal fun Context.copyToClipboard(label: String, text: String) {
    // Fase 5A: los clips de tarjeta / crash son sensibles; en Android 13+ el sistema
    // esconde su vista previa. Esto no impide k apps en primer plano los lean.
    val clip = ClipData.newPlainText(label, text)
    if (Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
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
        .setPositiveButton(positive) { _, _ -> onOk() }.setNegativeButton("Cancelar", null).showSecure()
}

/** Deja el contenido lejos de las barras del sistema i del teclado (targetSdk 35 dibuja de borde a borde). */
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
