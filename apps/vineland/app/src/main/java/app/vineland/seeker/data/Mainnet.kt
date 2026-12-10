package app.vineland.seeker.data

import org.json.JSONArray
import org.json.JSONObject

/**
 * Solana mainnet reads for plan 8 (pay with any token). The phone asks the
 * public RPC itself, so our relayer never learns which wallet is this one.
 * Nothing here signs or sends.
 */
object Mainnet {
    const val ENDPOINT = "https://api.mainnet-beta.solana.com"
    private const val TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
    private const val TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

    /** One balance of the wallet: SOL (as [AnyToken.SOL_MINT], account = owner) or a token account. */
    data class Holding(val mint: String, val account: String, val raw: Long, val decimals: Int)

    private suspend fun call(method: String, params: JSONArray) = jsonRpc(ENDPOINT, "mainnet", method, params)

    /** SOL plus every token account holding something (both token programs). */
    suspend fun holdings(owner: String): List<Holding> {
        val out = mutableListOf<Holding>()
        val lamports = call("getBalance", JSONArray().put(owner)).getJSONObject("result").getLong("value")
        if (lamports > 0) out += Holding(AnyToken.SOL_MINT, owner, lamports, 9)
        for (program in listOf(TOKEN, TOKEN_2022)) {
            val accs = call(
                "getTokenAccountsByOwner",
                JSONArray().put(owner).put(JSONObject().put("programId", program)).put(JSONObject().put("encoding", "jsonParsed")),
            ).getJSONObject("result").getJSONArray("value")
            for (i in 0 until accs.length()) {
                val a = accs.getJSONObject(i)
                val info = a.getJSONObject("account").getJSONObject("data").getJSONObject("parsed").getJSONObject("info")
                val amount = info.getJSONObject("tokenAmount")
                // A balance past Long (a meme supply) is left out, not wrapped.
                val raw = amount.getString("amount").toLongOrNull() ?: continue
                if (raw > 0) out += Holding(info.getString("mint"), a.getString("pubkey"), raw, amount.getInt("decimals"))
            }
        }
        return out
    }

    /** Lamports and token base units of [addresses] now (0 for an account that doesn't exist). */
    suspend fun balances(addresses: List<String>): List<Pair<Long, Long>> {
        val v = call(
            "getMultipleAccounts",
            JSONArray().put(JSONArray(addresses)).put(JSONObject().put("encoding", "jsonParsed").put("commitment", "confirmed")),
        ).getJSONObject("result").getJSONArray("value")
        return (0 until v.length()).map { amounts(v.optJSONObject(it)) }
    }

    /**
     * Simulate an unsigned transaction and read [addresses] as they would be
     * after it. Null error means it would succeed.
     */
    suspend fun simulate(txBase64: String, addresses: List<String>): Pair<String?, List<Pair<Long, Long>>> {
        val cfg = JSONObject()
            .put("encoding", "base64").put("sigVerify", false).put("replaceRecentBlockhash", false).put("commitment", "confirmed")
            .put("accounts", JSONObject().put("encoding", "jsonParsed").put("addresses", JSONArray(addresses)))
        val v = call("simulateTransaction", JSONArray().put(txBase64).put(cfg)).getJSONObject("result").getJSONObject("value")
        val err = v.opt("err")?.takeIf { it != JSONObject.NULL }?.toString()
        val accs = v.optJSONArray("accounts") ?: JSONArray()
        return err to (0 until accs.length()).map { amounts(accs.optJSONObject(it)) }
    }

    /** (lamports, token base units) of a jsonParsed account; (0, 0) if absent. */
    private fun amounts(a: JSONObject?): Pair<Long, Long> {
        if (a == null) return 0L to 0L
        val token = a.optJSONObject("data")?.optJSONObject("parsed")?.optJSONObject("info")
            ?.optJSONObject("tokenAmount")?.optString("amount")?.toLongOrNull() ?: 0L
        return a.optLong("lamports") to token
    }
}
