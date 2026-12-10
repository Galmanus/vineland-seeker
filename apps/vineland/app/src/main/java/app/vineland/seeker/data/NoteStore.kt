package app.vineland.seeker.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A private note: the secret that spends it, its value, and where it sits in
 * the pool's tree. Whoever has the secret has the money.
 *
 * A note is written [PENDING] before the wallet is asked to sign its deposit
 * (write-ahead: a crash after the deposit lands must not lose the secret),
 * and becomes [CONFIRMED] only once the pool's LeafRecord at [leafIndex]
 * holds exactly [leafHex].
 */
data class Note(
    val secretHex: String,
    val micro: Long,
    val leafIndex: Long,
    val leafHex: String = "",
    val status: String = CONFIRMED,
    val createdMs: Long = 0,
    /** SPENDING: this note's nullifier record; CHANGE: the parent's. */
    val nullifierPda: String = "",
) {
    companion object {
        const val PENDING = "pending"
        const val CONFIRMED = "confirmed"
        /** Handed to a relayer; gone once its nullifier record exists. */
        const val SPENDING = "spending"
        /** A payment's change: ours once its leaf shows up in the pool. */
        const val CHANGE = "change"
    }
}

/**
 * Notes live in one file under noBackupFilesDir, sealed with AES-256-GCM by a
 * key that never leaves the Android Keystore (plan 6, decision 3). The file
 * is `iv(12) ‖ ciphertext‖tag`; a write goes to a temp file and is renamed,
 * so a crash mid-write keeps the previous notes.
 *
 * Failure mode: uninstalling the app or clearing its data deletes the key,
 * and with it every note. A backup flow is out of scope for M2.
 */
class NoteStore(context: Context) {
    private val file = File(context.noBackupFilesDir, "notes.v1")

    fun load(): List<Note> {
        if (!file.exists()) return emptyList()
        val bytes = file.readBytes()
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
        val json = JSONArray(String(c.doFinal(bytes, 12, bytes.size - 12), Charsets.UTF_8))
        return List(json.length()) { i ->
            json.getJSONObject(i).let {
                Note(
                    it.getString("secret"), it.getLong("micro"), it.getLong("leaf"),
                    it.optString("leafHex"), it.optString("status", Note.CONFIRMED), it.optLong("created"),
                    it.optString("nullifierPda"),
                )
            }
        }
    }

    fun save(notes: List<Note>) {
        val json = JSONArray(
            notes.map {
                JSONObject().put("secret", it.secretHex).put("micro", it.micro).put("leaf", it.leafIndex)
                    .put("leafHex", it.leafHex).put("status", it.status).put("created", it.createdMs)
                    .put("nullifierPda", it.nullifierPda)
            },
        )
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val sealed = c.iv + c.doFinal(json.toString().toByteArray(Charsets.UTF_8))
        val tmp = File(file.parentFile, "notes.v1.tmp")
        writeSynced(tmp, sealed)
        check(tmp.renameTo(file)) { "could not replace the note file" }
    }

    /** Confirmed notes only: a pending deposit is not money yet. */
    fun balance(): Long = load().filter { it.status == Note.CONFIRMED }.sumOf { it.micro }

    @Synchronized
    fun update(f: (List<Note>) -> List<Note>) = save(f(load()))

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
        const val ALIAS = "vineland.notes.v1"
        const val TRANSFORM = "AES/GCM/NoPadding"
    }
}
