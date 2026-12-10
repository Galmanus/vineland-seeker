package app.vineland.seeker.data

import org.json.JSONArray
import org.json.JSONObject

/**
 * The Seeker Genesis Token: one per Seeker, a Token-2022 mint in Solana
 * Mobile's group. Ported from @solana-mobile/skr-genesis-token (decode.ts,
 * get-seeker-genesis-tokens.ts): a wallet holds one when a Token-2022 account
 * with a non-zero balance has a mint whose TokenGroupMember group and
 * MetadataPointer target are both [GROUP]. Read on mainnet from the phone.
 */
object SeekerGenesis {
    const val GROUP = "GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te"
    private const val TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
    private const val ACCOUNT_TYPE_OFFSET = 165
    private const val ACCOUNT_TYPE_MINT: Byte = 1
    private const val EXTENSIONS_OFFSET = 166
    private const val METADATA_POINTER = 18
    private const val TOKEN_GROUP_MEMBER = 23

    private val group: ByteArray = Base58.decode(GROUP)!!

    /** Where extension [type]'s body starts in a Token-2022 mint, or null. */
    fun extensionBody(d: ByteArray, type: Int): Int? {
        var i = EXTENSIONS_OFFSET
        while (i + 4 <= d.size) {
            val t = (d[i].toInt() and 0xff) or ((d[i + 1].toInt() and 0xff) shl 8)
            val len = (d[i + 2].toInt() and 0xff) or ((d[i + 3].toInt() and 0xff) shl 8)
            if (t == 0 || i + 4 + len > d.size) return null
            if (t == type) return i + 4
            i += 4 + len
        }
        return null
    }

    /** The SGT's member number if [mint] (account data) is one, else null. */
    fun memberNumber(mint: ByteArray): Long? {
        if (mint.size <= EXTENSIONS_OFFSET || mint[ACCOUNT_TYPE_OFFSET] != ACCOUNT_TYPE_MINT) return null
        val m = extensionBody(mint, TOKEN_GROUP_MEMBER) ?: return null
        val p = extensionBody(mint, METADATA_POINTER) ?: return null
        if (m + 72 > mint.size || p + 64 > mint.size) return null
        if (!mint.copyOfRange(m + 32, m + 64).contentEquals(group)) return null
        if (!mint.copyOfRange(p + 32, p + 64).contentEquals(group)) return null
        var n = 0L
        for (k in 7 downTo 0) n = (n shl 8) or (mint[m + 64 + k].toLong() and 0xff)
        return n
    }

    /** The lowest SGT member number [owner] holds on mainnet, or null for none. */
    suspend fun of(owner: String): Long? {
        val accs = jsonRpc(
            Mainnet.ENDPOINT, "mainnet", "getTokenAccountsByOwner",
            JSONArray().put(owner).put(JSONObject().put("programId", TOKEN_2022)).put(JSONObject().put("encoding", "jsonParsed")),
        ).getJSONObject("result").getJSONArray("value")
        val mints = (0 until accs.length()).mapNotNull { i ->
            val info = accs.getJSONObject(i).getJSONObject("account").getJSONObject("data").getJSONObject("parsed").getJSONObject("info")
            info.getString("mint").takeIf { info.getJSONObject("tokenAmount").getString("amount") != "0" }
        }.distinct().take(100)
        if (mints.isEmpty()) return null
        val v = jsonRpc(
            Mainnet.ENDPOINT, "mainnet", "getMultipleAccounts",
            JSONArray().put(JSONArray(mints)).put(JSONObject().put("encoding", "base64")),
        ).getJSONObject("result").getJSONArray("value")
        return (0 until v.length()).mapNotNull { i ->
            val a = v.optJSONObject(i) ?: return@mapNotNull null
            if (a.optString("owner") != TOKEN_2022) return@mapNotNull null
            memberNumber(java.util.Base64.getDecoder().decode(a.getJSONArray("data").getString(0)))
        }.minOrNull()
    }
}
