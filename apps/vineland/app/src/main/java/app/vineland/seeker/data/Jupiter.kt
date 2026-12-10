package app.vineland.seeker.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Jupiter Swap V2 (keyless, https://api.jup.ag/swap/v2): `GET /order` builds
 * the swap the wallet signs, `POST /execute` lands it. Only the Metis router
 * is allowed, so the person's wallet is the only signer.
 */
object Jupiter {
    private const val BASE = "https://api.jup.ag/swap/v2"

    /** A quote for exactly [amount] base units of [inputMint] into mainnet USDC, paid to [receiver]. */
    suspend fun order(inputMint: String, amount: Long, taker: String, receiver: String): AnyToken.Quote {
        val q = mapOf(
            "inputMint" to inputMint, "outputMint" to AnyToken.USDC_MAINNET, "amount" to amount.toString(),
            "taker" to taker, "excludeRouters" to "jupiterz,dflow,okx",
        // Jupiter refuses receiver == taker ("Receiver cannot be same as
        // taker"); paying yourself is a plain swap into your own account.
        ).plus(if (receiver != taker) mapOf("receiver" to receiver) else emptyMap()).entries.joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, "UTF-8")}" }
        val o = http("GET", "/order?$q", null)
        val tx = o.optString("transaction")
        if (tx.isEmpty()) throw IOException(o.optString("errorMessage").ifEmpty { o.optString("error", "Jupiter had no route for this token.") })
        return AnyToken.Quote(
            inAmount = o.getString("inAmount").toLong(),
            outAmount = o.getString("outAmount").toLong(),
            minOut = o.getString("otherAmountThreshold").toLong(),
            router = o.optString("router"),
            signatureFeePayer = o.optString("signatureFeePayer").takeIf { it.isNotEmpty() && it != "null" },
            requestId = o.getString("requestId"),
            transaction = tx,
        )
    }

    /** Land a signed order; returns its transaction signature. */
    suspend fun execute(signedBase64: String, requestId: String): String {
        val o = http("POST", "/execute", JSONObject().put("signedTransaction", signedBase64).put("requestId", requestId).toString())
        if (o.optString("status") != "Success") throw IOException(o.optString("error").ifEmpty { "The swap didn't land (code ${o.optInt("code")})." })
        return o.getString("signature")
    }

    private suspend fun http(method: String, path: String, body: String?): JSONObject = withContext(Dispatchers.IO) {
        val conn = URL(BASE + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 8_000
            conn.readTimeout = 60_000
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray()) }
            }
            val ok = conn.responseCode in 200..299
            val text = (if (ok) conn.inputStream else conn.errorStream)?.bufferedReader()?.use { it.readText() } ?: "{}"
            val o = runCatching { JSONObject(text) }.getOrElse { JSONObject().put("error", "Jupiter answered HTTP ${conn.responseCode}") }
            if (!ok && body == null) throw IOException(o.optString("error").ifEmpty { "Jupiter answered HTTP ${conn.responseCode}" })
            o
        } finally {
            conn.disconnect()
        }
    }
}
