package app.vineland.seeker.nfc

import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.cardemulation.HostApduService
import android.os.Bundle

/**
 * The merchant's phone as an NFC Forum Type 4 tag holding one charge
 * (`vineland:charge?...`), while the Charge screen shows it. Any phone that
 * reads NDEF sees the charge; Vineland opens on it (the URI's scheme, plus an
 * Android Application Record). With no charge showing, the tag answers
 * "file not found" to everything: nothing is served by accident.
 *
 * APDUs (NFC Forum Type 4 Tag, v2.0): SELECT the NDEF application by AID,
 * SELECT the capability container (E103) or the NDEF file (E104), READ
 * BINARY at an offset. Writes are refused.
 */
class ChargeTagService : HostApduService() {
    private var selectedApp = false
    private var file: ByteArray? = null

    override fun processCommandApdu(apdu: ByteArray, extras: Bundle?): ByteArray {
        val ndef = current ?: return NOT_FOUND
        if (apdu.size < 4) return NOT_FOUND
        val ins = apdu[1].toInt() and 0xff
        val p1 = apdu[2].toInt() and 0xff
        when {
            ins == 0xA4 && p1 == 0x04 -> {
                selectedApp = apdu.size >= 5 + AID.size && apdu.copyOfRange(5, 5 + AID.size).contentEquals(AID)
                file = null
                return if (selectedApp) OK else NOT_FOUND
            }
            ins == 0xA4 && p1 == 0x00 && selectedApp && apdu.size >= 7 -> {
                val id = ((apdu[5].toInt() and 0xff) shl 8) or (apdu[6].toInt() and 0xff)
                file = when (id) {
                    0xE103 -> CC
                    0xE104 -> byteArrayOf((ndef.size shr 8).toByte(), ndef.size.toByte()) + ndef
                    else -> null
                }
                return if (file != null) OK else NOT_FOUND
            }
            ins == 0xB0 && selectedApp -> {
                val f = file ?: return NOT_FOUND
                val offset = (p1 shl 8) or (apdu[3].toInt() and 0xff)
                val le = if (apdu.size >= 5) (apdu[4].toInt() and 0xff).let { if (it == 0) 256 else it } else 256
                if (offset > f.size) return WRONG_OFFSET
                return f.copyOfRange(offset, minOf(f.size, offset + le)) + OK
            }
        }
        return NOT_FOUND
    }

    override fun onDeactivated(reason: Int) {
        selectedApp = false
        file = null
    }

    companion object {
        /** NFC Forum NDEF Tag Application. */
        private val AID = byteArrayOf(0xD2.toByte(), 0x76, 0x00, 0x00, 0x85.toByte(), 0x01, 0x01)
        private val OK = byteArrayOf(0x90.toByte(), 0x00)
        private val NOT_FOUND = byteArrayOf(0x6A, 0x82.toByte())
        private val WRONG_OFFSET = byteArrayOf(0x6B, 0x00)

        /** Capability container: 15 bytes, mapping 2.0, MLe 0x003B, MLc 0x0034,
         *  NDEF file E104 up to 2048 bytes, read open, write denied. */
        private val CC = byteArrayOf(
            0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34,
            0x04, 0x06, 0xE1.toByte(), 0x04, 0x08, 0x00, 0x00, 0xFF.toByte(),
        )

        /** The NDEF message being served, or null when no charge is showing. */
        @Volatile
        private var current: ByteArray? = null

        /** Serve [uri] (a `vineland:charge?` URI) until [clear]. */
        fun show(uri: String) {
            current = NdefMessage(
                NdefRecord.createUri(uri),
                NdefRecord.createApplicationRecord("app.vineland.seeker"),
            ).toByteArray()
        }

        fun clear() {
            current = null
        }
    }
}
