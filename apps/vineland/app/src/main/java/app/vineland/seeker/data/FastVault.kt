package app.vineland.seeker.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import app.vineland.seeker.Native
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fast: one vineland-pq vault per phone, spent with a Falcon-512 key that
 * never leaves it. The relayer opens the vault and pays every fee, so the
 * connected wallet is never next to it; the vault is filled by a Private
 * exit (Move to Fast), and pays any amount in one transaction.
 *
 * The identity (signing key, vault id, salt) is sealed like the notes:
 * AES-256-GCM under a Keystore key, in noBackupFilesDir. It is written before
 * the vault is opened, so a crash between the two only means the next start
 * finds the vault already open. Failure mode: clearing the app's data loses
 * the key, and with it whatever the vault holds.
 */
class FastVault(context: Context) {
    data class Id(
        val sk: String, val pk: String, val vaultId: String, val salt: String,
        val pkHash: String, val auth: String, val vault: String, val tokens: String, val opened: Boolean,
    )

    private val file = File(context.noBackupFilesDir, "fast.v1")
    private val lock = Mutex()

    /** The vault, created and opened on first use. Throws if the relayer can't open it. */
    suspend fun ensure(): Id = lock.withLock {
        withContext(Dispatchers.IO) {
            var id = load() ?: create().also { save(it) }
            if (!id.opened) {
                // Opened before a crash or a lost answer: it exists already.
                if (runCatching { Relayer.fastVault(id.vault) }.isFailure) Relayer.fastOpen(id.pk, id.vaultId, id.auth)
                id = id.copy(opened = true)
                save(id)
                Log.i(TAG, "fast vault ${id.vault}")
            }
            id
        }
    }

    suspend fun state(): Relayer.Vault = Relayer.fastVault(ensure().vault)

    /** Pay [micro] to [toOwner]'s USDC account, on a signature made here. */
    suspend fun pay(toOwner: String, micro: Long): Payer.Result {
        val id = runCatching { ensure() }.getOrElse { return Payer.Result.Failed("The relayer isn't reachable. Nothing was sent.") }
        val v = runCatching { Relayer.fastVault(id.vault) }.getOrElse { return Payer.Result.Failed("Couldn't read your Fast vault. Nothing was sent.") }
        if (v.micro < micro) return Payer.Result.Failed("Your Fast vault holds ${formatUsdc(v.micro)} USDC.")
        val dest = Native.address("ata", toOwner, v.mint, 0)
        if (dest.isEmpty()) return Payer.Result.Failed("That isn't a Solana address.")
        // The nonce read here is signed: if this spend lands and a retry
        // follows, the retry fails on chain instead of paying twice.
        val sig = withContext(Dispatchers.Default) { Native.fastSign(id.sk, Devnet.PQ, id.vault, v.nonce, dest, micro) }
        if (sig.startsWith("err")) return Payer.Result.Failed(sig.lines().getOrElse(1) { "Signing failed." })
        return runCatching { Relayer.fastSpend(id.vault, id.pkHash, id.salt, sig, toOwner, micro) }
            .fold({ Payer.Result.Paid(micro, micro, 0, it) }, { Payer.Result.Failed(it.message ?: "The relayer refused. Nothing was sent.") })
    }

    /**
     * Let [agent] spend up to [cap] micro-USDC per [window] seconds from this
     * vault, only to [providers], until [expiry] (unix seconds). The rules are
     * Falcon-signed here over the vault's nonce; the relayer only files them.
     */
    suspend fun grant(agent: String, cap: Long, window: Long, expiry: Long, providers: List<String>): Result<String> = runCatching {
        val id = ensure()
        val v = Relayer.fastVault(id.vault)
        val sig = withContext(Dispatchers.Default) {
            Native.fastGrantSign(id.sk, Devnet.PQ, id.vault, v.nonce, agent, cap, window, expiry, providers.joinToString(","))
        }
        check(!sig.startsWith("err")) { sig.lines().getOrElse(1) { "Signing failed." } }
        Relayer.fastGrant(id.vault, id.pkHash, id.salt, sig, agent, cap, window, expiry, providers)
    }

    /** Revoke [agent] with a Falcon signature: from then on the chain refuses it. */
    suspend fun revoke(agent: String): Result<String> = runCatching {
        val id = ensure()
        val v = Relayer.fastVault(id.vault)
        val sig = withContext(Dispatchers.Default) { Native.fastRevokeSign(id.sk, Devnet.PQ, id.vault, v.nonce, agent) }
        check(!sig.startsWith("err")) { sig.lines().getOrElse(1) { "Signing failed." } }
        Relayer.fastRevoke(id.vault, id.pkHash, id.salt, sig, agent)
    }

    private fun create(): Id {
        val (sk, pk, vaultId, salt) = Native.fastKeygen().lines().also { check(it.size >= 4) { "keygen failed" } }
        val ids = Native.fastIds(Devnet.PQ, pk, vaultId, salt).lines()
        check(ids.firstOrNull() == "ok") { ids.getOrElse(1) { "bad Fast ids" } }
        return Id(sk, pk, vaultId, salt, ids[1], ids[2], ids[3], ids[4], opened = false)
    }

    private fun load(): Id? {
        if (!file.exists()) return null
        val bytes = file.readBytes()
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
        val o = JSONObject(String(c.doFinal(bytes, 12, bytes.size - 12), Charsets.UTF_8))
        return Id(
            o.getString("sk"), o.getString("pk"), o.getString("vaultId"), o.getString("salt"),
            o.getString("pkHash"), o.getString("auth"), o.getString("vault"), o.getString("tokens"), o.getBoolean("opened"),
        )
    }

    private fun save(id: Id) {
        val o = JSONObject().put("sk", id.sk).put("pk", id.pk).put("vaultId", id.vaultId).put("salt", id.salt)
            .put("pkHash", id.pkHash).put("auth", id.auth).put("vault", id.vault).put("tokens", id.tokens).put("opened", id.opened)
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val tmp = File(file.parentFile, "fast.v1.tmp")
        writeSynced(tmp, c.iv + c.doFinal(o.toString().toByteArray(Charsets.UTF_8)))
        check(tmp.renameTo(file)) { "could not replace the Fast key file" }
    }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as SecretKey?)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
        }.generateKey()
    }

    private companion object {
        const val ALIAS = "vineland.fast.v1"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val TAG = "vineland"
    }
}
