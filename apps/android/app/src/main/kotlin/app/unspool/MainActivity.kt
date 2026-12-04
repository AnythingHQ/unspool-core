package app.unspool

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var message: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        message = TextView(this).apply { text = "Scan the code shown by Unspool on your Mac or Windows PC with the camera." }
        val field = EditText(this).apply { hint = "unspool://pair#…" }
        val button = Button(this).apply {
            text = "Pair"
            setOnClickListener { pair(field.text.toString()) }
        }
        setContentView(
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(48, 48, 48, 48)
                addView(message)
                addView(field)
                addView(button)
            },
        )
        intent?.dataString?.let { pair(it) }
    }

    private fun pair(invite: String) {
        message.text = "Pairing…"
        Thread {
            val result = try {
                Store.pairWith(this, invite)
                "Paired. Share a file to Unspool from any app. Pair again to add another computer."
            } catch (error: Exception) {
                "Pairing failed: ${error.message}"
            }
            runOnUiThread { message.text = result }
        }.start()
    }
}
