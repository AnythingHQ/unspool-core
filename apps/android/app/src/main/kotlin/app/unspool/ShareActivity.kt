package app.unspool

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.work.Constraints
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.io.File
import java.util.UUID

class ShareActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Store.pair(this) == null) {
            Toast.makeText(this, "Open Unspool and pair with a computer first.", Toast.LENGTH_LONG).show()
            return finish()
        }
        Thread {
            val options = try { Store.destinations(this) } catch (error: Exception) { emptyList() }
            runOnUiThread {
                if (options.size > 1) {
                    android.app.AlertDialog.Builder(this)
                        .setTitle("Send to")
                        .setItems(options.map { it.second }.toTypedArray()) { _, which ->
                            Store.choose(this, options[which].first)
                            begin(options[which].first)
                        }
                        .setOnCancelListener { finish() }
                        .show()
                } else {
                    begin(options.firstOrNull()?.first ?: Store.pair(this)!!)
                }
            }
        }.start()
    }

    private fun begin(pair: String) {
        val uris = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))
            Intent.ACTION_SEND_MULTIPLE -> intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
            else -> emptyList()
        }
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
        if (uris.isEmpty() && text != null && (text.startsWith("https://") || text.startsWith("http://"))) {
            val request = OneTimeWorkRequestBuilder<SendWorker>()
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .setInputData(workDataOf("link" to text, "pair" to pair))
                .build()
            WorkManager.getInstance(this).enqueue(request)
            Toast.makeText(this, "Sending link…", Toast.LENGTH_SHORT).show()
            return finish()
        }
        Thread {
            val staged = uris.mapNotNull { stage(it) }
            runOnUiThread {
                staged.forEach { (file, name, mime) -> enqueue(pair, file, name, mime) }
                val text = if (staged.isEmpty()) "Nothing to send." else "Sending…"
                Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
                finish()
            }
        }.start()
    }

    private fun stage(uri: Uri): Triple<File, String, String?>? {
        val name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { if (it.moveToFirst()) it.getString(0) else null } ?: uri.lastPathSegment ?: "file"
        val folder = File(filesDir, "outbox/${UUID.randomUUID()}").apply { mkdirs() }
        val target = File(folder, "payload")
        return try {
            contentResolver.openInputStream(uri)?.use { input -> target.outputStream().use { input.copyTo(it) } }
                ?: return null
            Triple(target, name, contentResolver.getType(uri))
        } catch (error: Exception) {
            folder.deleteRecursively()
            null
        }
    }

    private fun enqueue(pair: String, file: File, name: String, mime: String?) {
        val request = OneTimeWorkRequestBuilder<SendWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .setInputData(workDataOf("path" to file.path, "pair" to pair, "name" to name, "mime" to mime))
            .build()
        WorkManager.getInstance(this).enqueue(request)
    }
}
