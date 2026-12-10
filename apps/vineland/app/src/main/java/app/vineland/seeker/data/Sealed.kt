package app.vineland.seeker.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A text file sealed with AES-256-GCM under a Keystore key of its own, in
 * noBackupFilesDir: `iv(12) ‖ ciphertext‖tag`, replaced by rename so a crash
 * mid-write keeps the previous version. The same scheme as NoteStore.
 */
class SealedFile(context: Context, name: String, private val alias: String) {
    private val file = File(context.noBackupFilesDir, name)

    fun read(): String? {
        if (!file.exists()) return null
        val bytes = file.readBytes()
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
        return String(c.doFinal(bytes, 12, bytes.size - 12), Charsets.UTF_8)
    }

    fun write(text: String) {
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val tmp = File(file.parentFile, file.name + ".tmp")
        writeSynced(tmp, c.iv + c.doFinal(text.toByteArray(Charsets.UTF_8)))
        check(tmp.renameTo(file)) { "could not replace ${file.name}" }
    }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as SecretKey?)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
        }.generateKey()
    }

    private companion object {
        const val TRANSFORM = "AES/GCM/NoPadding"
    }
}

/**
 * Write [bytes] to [f] and flush them to storage before the caller renames it
 * into place: a power cut after the rename must not leave a truncated file
 * (a sealed file that fails to decrypt is a lost key or lost notes).
 */
fun writeSynced(f: java.io.File, bytes: ByteArray) {
    java.io.FileOutputStream(f).use { it.write(bytes); it.fd.sync() }
}
