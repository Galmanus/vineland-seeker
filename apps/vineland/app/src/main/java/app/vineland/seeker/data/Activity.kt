package app.vineland.seeker.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * One thing this phone did. [setSize] is the anonymity set of a Private exit,
 * else 0. [note] is the token a PaidToken spent (its symbol), else empty.
 */
data class Entry(val kind: Kind, val micro: Long, val setSize: Int, val sig: String, val atMs: Long, val note: String = "") {
    /** PaidToken is on mainnet; every other kind on devnet. */
    enum class Kind { PaidPrivate, PaidFast, Moved, Shielded, Received, PaidToken, ToWallet }
}

/**
 * What this phone did, newest first, kept only here (sealed like the notes):
 * no server knows it. It records what the app saw succeed; the chain stays the
 * source of truth for balances.
 */
class ActivityLog(context: Context) {
    private val file = SealedFile(context, "activity.v1", "vineland.activity.v1")

    @Synchronized
    fun load(): List<Entry> = runCatching {
        val a = JSONArray(file.read() ?: return emptyList())
        List(a.length()) { i ->
            a.getJSONObject(i).let {
                Entry(Entry.Kind.valueOf(it.getString("kind")), it.getLong("micro"), it.optInt("set"), it.optString("sig"), it.getLong("at"), it.optString("note"))
            }
        }
    }.getOrDefault(emptyList())

    @Synchronized
    fun add(e: Entry) {
        val all = (listOf(e) + load()).take(MAX)
        file.write(JSONArray(all.map { JSONObject().put("kind", it.kind.name).put("micro", it.micro).put("set", it.setSize).put("sig", it.sig).put("at", it.atMs).put("note", it.note) }).toString())
    }

    private companion object {
        const val MAX = 50
    }
}
