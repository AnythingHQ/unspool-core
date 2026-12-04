package app.unspool

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import uniffi.unspool_client.Client
import uniffi.unspool_client.Secrets
import uniffi.unspool_client.generateSecrets

object Store {
    private fun prefs(context: Context): SharedPreferences {
        val key = MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        return EncryptedSharedPreferences.create(
            context,
            "unspool",
            key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    @Synchronized
    fun secrets(context: Context): Secrets {
        val prefs = prefs(context)
        prefs.getString("secrets", null)?.let { text ->
            val bytes = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            if (bytes.size == 96) {
                return Secrets(bytes.copyOfRange(0, 32), bytes.copyOfRange(32, 64), bytes.copyOfRange(64, 96))
            }
        }
        val fresh = generateSecrets()
        val all = fresh.device + fresh.agreement + fresh.root
        prefs.edit().putString("secrets", all.joinToString("") { "%02x".format(it) }).apply()
        return fresh
    }

    fun origin(context: Context): String? = prefs(context).getString("origin", null)

    fun pair(context: Context): String? = prefs(context).getString("pair", null)

    fun client(context: Context): Client =
        Client(origin(context) ?: error("not paired"), secrets(context)).also { it.setLan(false) }

    fun names(context: Context): Map<String, String> {
        val text = prefs(context).getString("names", null) ?: return emptyMap()
        val json = org.json.JSONObject(text)
        return json.keys().asSequence().associateWith { json.getString(it) }
    }

    fun destinations(context: Context): List<Pair<String, String>> {
        val names = names(context)
        return client(context).pairings().map { it.id to (names[it.id] ?: "Computer") }
    }

    fun choose(context: Context, id: String) {
        prefs(context).edit().putString("pair", id).apply()
    }

    fun pairWith(context: Context, invite: String) {
        val payload = invite.trim().substringAfter('#')
        val json = String(android.util.Base64.decode(payload, android.util.Base64.URL_SAFE))
        val origin = org.json.JSONObject(json).getString("origin")
        prefs(context).edit().putString("origin", origin).apply()
        val pairing = client(context).pair(invite.trim())
        val names = org.json.JSONObject(names(context))
        pairing.name?.let { names.put(pairing.id, it) }
        prefs(context).edit().putString("pair", pairing.id).putString("names", names.toString()).apply()
    }
}
