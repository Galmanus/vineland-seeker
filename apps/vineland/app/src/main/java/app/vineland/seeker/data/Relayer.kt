package app.vineland.seeker.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * The Private-payment relayer (programs/vineland-value-pool examples/relayer.rs).
 * It sees the proofs and the payout, never the note's secret, and cannot
 * change the recipient or its fee: both are bound into the proofs.
 *
 * Dev build: the relayer runs on the laptop and reaches the phone through
 * `adb reverse tcp:18787 tcp:18787`. A public host comes with Manuel's word.
 */
object Relayer {
    val URL_BASE: String = app.vineland.seeker.BuildConfig.RELAYER_URL

    data class Info(val relayerToken: String, val fee: Long)
    data class Vault(val nonce: Long, val micro: Long, val mint: String)
    data class Job(val state: String, val phase: String, val done: Int, val total: Int, val sig: String, val error: String)

    suspend fun info(): Info = get("/info").let { Info(it.getString("relayer_token"), it.getLong("fee")) }

    /** The job id, or an IOException carrying the relayer's refusal. */
    suspend fun pay(body: String): Long = request("POST", "/pay", body).getLong("job")

    suspend fun job(id: Long): Job = get("/job/$id").let {
        Job(it.optString("state"), it.optString("phase"), it.optInt("done"), it.optInt("total"), it.optString("sig"), it.optString("error"))
    }

    suspend fun prices(): PriceTable = get("/prices").let { o ->
        val m = o.getJSONObject("usdc_micro")
        PriceTable(m.keys().asSequence().associateWith { m.getLong(it) }, o.getLong("updated_at"), o.optString("attribution", "Price data by CoinGecko"))
    }

    /** CoinGecko's top Solana pools' tokens, priced: the same for every phone. */
    suspend fun tokensPopular(): Map<String, TokenPrice> = tokens(get("/tokens/popular"))

    /** [mints] priced by CoinGecko (at most 30); a mint it can't price is absent. */
    suspend fun tokens(mints: List<String>): Map<String, TokenPrice> = tokens(get("/tokens?mints=" + mints.joinToString(",")))

    private fun tokens(o: JSONObject): Map<String, TokenPrice> {
        val t = o.getJSONObject("tokens")
        return t.keys().asSequence().associateWith { m ->
            val x = t.getJSONObject(m)
            val sc = x.optJSONObject("scan")?.let { j ->
                val w = j.optJSONArray("warnings")
                TokenScan(
                    j.optDouble("gt_score").takeIf { it.isFinite() }, j.optDouble("top10_pct").takeIf { it.isFinite() },
                    j.optBoolean("verified"), j.optBoolean("blocks"),
                    if (w == null) emptyList() else (0 until w.length()).map { w.getString(it) },
                )
            }
            TokenPrice(x.optString("symbol"), x.optString("name"), x.optInt("decimals"), x.getDouble("usd"), x.optDouble("liquidity_usd", 0.0), sc)
        }
    }

    /** Fast: the relayer registers the key and opens the vault, paying the rent. */
    suspend fun fastOpen(pk: String, vaultId: String, auth: String): String =
        request("POST", "/fast/open", JSONObject().put("pk", pk).put("vault_id", vaultId).put("auth", auth).toString()).getString("vault")

    /**
     * Devnet starter funds for an empty wallet (once per wallet, capped per
     * day), plus a little USDC in [vault], this phone's empty Fast vault.
     * Returns the USDC that went to the vault (0 if none).
     */
    /** Starter funds: the USDC sent to the wallet and to the Fast vault. */
    suspend fun starter(owner: String, vault: String?): Pair<Long, Long> {
        val body = JSONObject().put("owner", owner)
        if (vault != null) body.put("vault", vault)
        val r = request("POST", "/starter", body.toString())
        return r.optLong("usdc", 0) to r.optLong("fast", 0)
    }

    suspend fun fastVault(vault: String): Vault =
        get("/fast/vault/$vault").let { Vault(it.getLong("nonce"), it.getLong("balance"), it.getString("mint")) }

    /** The transaction signature of a Falcon-signed spend. */
    suspend fun fastSpend(vault: String, pkHash: String, salt: String, sig: String, to: String, micro: Long): String =
        request(
            "POST", "/fast/spend",
            JSONObject().put("vault", vault).put("pk_hash", pkHash).put("salt", salt).put("sig", sig).put("to", to).put("amount", micro).toString(),
        ).getString("sig")

    /** An agent's allowance as vineland-pq keeps it. */
    data class Session(
        val cap: Long, val window: Long, val expiry: Long, val windowStart: Long, val spent: Long,
        val revoked: Boolean, val providers: List<String>,
    )

    /** The relayer's demo agent, or null when it runs none. */
    suspend fun agent(): String? = runCatching { get("/agent").getString("agent") }.getOrNull()

    /** The allowance [agent] holds on [vault], or null if it was never granted. */
    suspend fun session(vault: String, agent: String): Session? = runCatching { get("/fast/session/$vault/$agent") }.getOrNull()?.let { o ->
        val p = o.getJSONArray("providers")
        Session(
            o.getLong("cap"), o.getLong("window"), o.getLong("expiry"), o.getLong("window_start"), o.getLong("spent"),
            o.getBoolean("revoked"), (0 until p.length()).map { p.getString(it) },
        )
    }

    suspend fun fastGrant(vault: String, pkHash: String, salt: String, sig: String, agent: String, cap: Long, window: Long, expiry: Long, providers: List<String>): String =
        request(
            "POST", "/fast/grant",
            JSONObject().put("vault", vault).put("pk_hash", pkHash).put("salt", salt).put("sig", sig).put("agent", agent)
                .put("cap", cap).put("window", window).put("expiry", expiry).put("providers", org.json.JSONArray(providers)).toString(),
        ).getString("sig")

    suspend fun fastRevoke(vault: String, pkHash: String, salt: String, sig: String, agent: String): String =
        request(
            "POST", "/fast/revoke",
            JSONObject().put("vault", vault).put("pk_hash", pkHash).put("salt", salt).put("sig", sig).put("agent", agent).toString(),
        ).getString("sig")

    /** Ask the demo agent to pay [micro] from [vault] to [to]; the chain checks the rules. */
    suspend fun agentPay(vault: String, to: String, micro: Long): String =
        request("POST", "/agent/pay", JSONObject().put("vault", vault).put("to", to).put("amount", micro).toString()).getString("sig")

    private suspend fun get(path: String) = request("GET", path, null)

    private suspend fun request(method: String, path: String, body: String?): JSONObject = withContext(Dispatchers.IO) {
        val conn = URL(URL_BASE + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 5_000
            conn.readTimeout = 60_000
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray()) }
            }
            val ok = conn.responseCode == 200
            val text = (if (ok) conn.inputStream else conn.errorStream)?.bufferedReader()?.use { it.readText() } ?: "{}"
            val o = JSONObject(text)
            if (!ok) throw IOException(o.optString("error", "the relayer refused (HTTP ${conn.responseCode})"))
            o
        } finally {
            conn.disconnect()
        }
    }
}
