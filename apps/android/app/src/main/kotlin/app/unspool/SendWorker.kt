package app.unspool

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import java.io.File
import uniffi.unspool_client.ClientException

class SendWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        inputData.getString("link")?.let { link ->
            val pair = inputData.getString("pair") ?: return Result.failure()
            return try {
                Store.client(applicationContext).sendLink(pair, link)
                Result.success()
            } catch (error: ClientException.Network) {
                Result.retry()
            } catch (error: Exception) {
                Result.failure()
            }
        }
        val path = inputData.getString("path") ?: return Result.failure()
        val pair = inputData.getString("pair") ?: return Result.failure()
        val folder = File(path).parentFile
        val record = File(folder, "transfer")
        return try {
            val client = Store.client(applicationContext)
            val transfer = if (record.exists()) {
                record.readText()
            } else {
                client.prepare(pair, path, inputData.getString("name"), inputData.getString("mime"))
                    .also { record.writeText(it) }
            }
            client.resume(transfer, path, null)
            folder?.deleteRecursively()
            Result.success()
        } catch (error: ClientException.Network) {
            Result.retry()
        } catch (error: ClientException.Status) {
            if (error.code.toInt() >= 500 || error.code.toInt() == 429) Result.retry() else fail(folder)
        } catch (error: Exception) {
            fail(folder)
        }
    }

    private fun fail(folder: File?): Result {
        folder?.deleteRecursively()
        return Result.failure()
    }
}
