package app.vineland.seeker.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Base64

class SeekerGenesisTest {
    // Mainnet mint 5mXbkqKz883aufhAsx3p5Z1NcvD2ppZbdTTznM6oUKLj (the SGT in Solana
    // Mobile's docs), read with getAccountInfo base64 on 2026-12-10.
    private val sgt = Base64.getDecoder().decode("AQAAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AQAAAAAAAAAAAQEAAADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpvQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARIAQADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpveWJkm0XmBofiHcH5IkGhI6YGUP+gVGTmnUrqnPiEJ7pDAAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AwAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9FgBAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9Rtbm56e2Wpp6IcN4mzsGGaAfQo0zuMd+o6vhmFUcUrgXAEgARtbm56e2Wpp6IcN4mzsGGaAfQo0zuMd+o6vhmFUcUrjliZJtF5gaH4h3B+SJBoSOmBlD/oFRk5p1K6pz4hCe6RQAAAAAAAAA")

    @Test fun a_real_seeker_genesis_mint_decodes_to_its_member_number() {
        val n = SeekerGenesis.memberNumber(sgt)
        assertNotNull(n)
        assertEquals(true, n!! > 0L)
    }

    @Test fun a_mint_outside_the_group_or_without_the_metadata_pointer_is_not_one() {
        // Same bytes with the group member's group changed: another collection.
        val other = sgt.copyOf()
        val member = SeekerGenesis.extensionBody(other, 23)!!
        other[member + 32] = (other[member + 32] + 1).toByte()
        assertNull(SeekerGenesis.memberNumber(other))
        // Metadata pointing elsewhere.
        val meta = sgt.copyOf()
        val ptr = SeekerGenesis.extensionBody(meta, 18)!!
        meta[ptr + 32] = (meta[ptr + 32] + 1).toByte()
        assertNull(SeekerGenesis.memberNumber(meta))
        // Not a mint (account type byte), and too short.
        val acct = sgt.copyOf().also { it[165] = 2 }
        assertNull(SeekerGenesis.memberNumber(acct))
        assertNull(SeekerGenesis.memberNumber(sgt.copyOf(160)))
    }
}
