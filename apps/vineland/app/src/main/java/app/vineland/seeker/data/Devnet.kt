package app.vineland.seeker.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64

/** Solana JSON-RPC reads against devnet. Nothing here signs or sends: the wallet does. */
object Devnet {
    const val ENDPOINT = "https://api.devnet.solana.com"
    /** programs/vineland-value-pool declare_id. */
    const val VALUE_POOL = "Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE"
    /** The product pool (operator authority, Circle devnet USDC, k_min 2). */
    const val POOL = "e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb"
    const val TREE = "5fXByYrGqMxd3nT3riSDSQ8J6t9mr5Dn4Qe8VWmCoyM9"
    const val SCREENING = "J29bWqNuaCdZ8eKAnCJSvpWveYnejDE4wkBQV4zexdve"
    /** vineland-pq: Fast vaults, spent with a Falcon-512 signature. */
    const val PQ = "J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6"
    /** Circle's devnet USDC: what faucet.circle.com sends on Solana Devnet. */
    const val USDC_MINT = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"

    /** An account's data at "confirmed", or null when it does not exist. */
    suspend fun accountData(address: String): ByteArray? {
        val v = call("getAccountInfo", JSONArray().put(address).put(JSONObject().put("encoding", "base64").put("commitment", "confirmed")))
            .getJSONObject("result")
        if (v.isNull("value")) return null
        return Base64.getDecoder().decode(v.getJSONObject("value").getJSONArray("data").getString(0))
    }

    /**
     * Every leaf of the product pool, 32 bytes each, by index (LeafRecord:
     * discriminator, pool, leaf, index, bump). Null if an index is missing:
     * a partial read must never become a wrong Merkle path.
     */
    suspend fun leaves(): ByteArray? {
        val filters = JSONArray()
            .put(JSONObject().put("dataSize", 77))
            .put(JSONObject().put("memcmp", JSONObject().put("offset", 8).put("bytes", POOL)))
        val list = call(
            "getProgramAccounts",
            JSONArray().put(VALUE_POOL).put(JSONObject().put("encoding", "base64").put("commitment", "confirmed").put("filters", filters)),
        ).getJSONArray("result")
        val byIndex = HashMap<Int, ByteArray>()
        for (i in 0 until list.length()) {
            val d = Base64.getDecoder().decode(list.getJSONObject(i).getJSONObject("account").getJSONArray("data").getString(0))
            val index = (0..3).fold(0) { v, k -> v or ((d[72 + k].toInt() and 0xff) shl (8 * k)) }
            byIndex[index] = d.copyOfRange(40, 72)
        }
        val out = ByteArray(32 * byIndex.size)
        for (i in 0 until byIndex.size) (byIndex[i] ?: return null).copyInto(out, 32 * i)
        return out
    }

    /** The pool's fee in basis points (first tier: offset 124, u16). */
    fun feeBps(pool: ByteArray): Int = (pool[124].toInt() and 0xff) or ((pool[125].toInt() and 0xff) shl 8)

    suspend fun latestBlockhash(): String =
        call("getLatestBlockhash", JSONArray().put(JSONObject().put("commitment", "confirmed")))
            .getJSONObject("result").getJSONObject("value").getString("blockhash")

    /** Base units in a token account; 0 when the account does not exist. */
    suspend fun tokenMicro(account: String): Long {
        val d = accountData(account) ?: return 0
        if (d.size < 72) return 0
        var v = 0L
        for (i in 7 downTo 0) v = (v shl 8) or (d[64 + i].toLong() and 0xff)
        return v
    }

    suspend fun lamports(address: String): Long =
        call("getBalance", JSONArray().put(address)).getJSONObject("result").getLong("value")

    /** True only when [program] exists on devnet and is executable. */
    suspend fun isDeployed(program: String): Boolean {
        val result = call("getAccountInfo", JSONArray().put(program).put(JSONObject().put("encoding", "base64")))
            .getJSONObject("result")
        return !result.isNull("value") && result.getJSONObject("value").optBoolean("executable")
    }

    private suspend fun call(method: String, params: JSONArray): JSONObject = jsonRpc(ENDPOINT, "devnet", method, params)
}

/** One Solana JSON-RPC call; throws on HTTP or RPC errors. */
suspend fun jsonRpc(endpoint: String, name: String, method: String, params: JSONArray): JSONObject = withContext(Dispatchers.IO) {
    val conn = URL(endpoint).openConnection() as HttpURLConnection
    try {
        conn.requestMethod = "POST"
        conn.connectTimeout = 8_000
        conn.readTimeout = 15_000
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        val body = JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", method).put("params", params)
        conn.outputStream.use { it.write(body.toString().toByteArray()) }
        if (conn.responseCode != 200) throw IOException("$name answered HTTP ${conn.responseCode}")
        val o = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        o.optJSONObject("error")?.let { throw IOException(it.optString("message")) }
        o
    } finally {
        conn.disconnect()
    }
}

/** Four decimals, truncated. */
fun formatSol(lamports: Long): String = "%d.%04d".format(lamports / 1_000_000_000, (lamports % 1_000_000_000) / 100_000)
