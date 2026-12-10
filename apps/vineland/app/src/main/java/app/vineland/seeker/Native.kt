package app.vineland.seeker

/** The Rust core (`mobile/vineland-core`). Every call is blocking: run it off the main thread. */
object Native {
    init {
        System.loadLibrary("vineland_core")
    }

    /** Proves transfer + membership `runs` times on this phone; one JSON object per run. */
    @JvmStatic
    external fun benchProve(runs: Int): String

    /**
     * A fresh note of [micro] and the unsigned transactions that shield it.
     * Lines: `ok`, secret, inner, leaf (hex), index, then one transaction per
     * line (hex), the deposit first; or `err` and a sentence.
     */
    @JvmStatic
    external fun shieldPlan(
        program: String, pool: String, poolData: ByteArray, treeData: ByteArray, screeningData: ByteArray,
        depositor: String, micro: Long, blockhash: String, list: String,
    ): String

    /** `ok` then the unsigned inserts that fold every leaf the pool has; or `err` and a sentence. */
    @JvmStatic
    external fun foldPlan(program: String, pool: String, poolData: ByteArray, treeData: ByteArray, payer: String, blockhash: String): String

    /**
     * Prove a Private payment of [vPub] from one note to [recipient]'s USDC
     * account. [leaves] is every leaf of the pool, 32 bytes each, by index.
     * Lines: `ok`, change secret, change value, change leaf, nullifier, the
     * nullifier record's address, anonymity set size, relayer JSON body; or
     * `err` and a sentence. [recipientToken] empty pays [recipient]'s ATA;
     * otherwise that token account (Move to Fast: the vault's).
     */
    @JvmStatic
    external fun payProve(
        program: String, pool: String, poolData: ByteArray, treeData: ByteArray, leaves: ByteArray,
        secretHex: String, value: Long, index: Int, recipient: String, recipientToken: String,
        relayerToken: String, relayerFee: Long, vPub: Long,
    ): String

    /** A new Fast identity: lines sk, pk, vault id, salt (hex). */
    @JvmStatic
    external fun fastKeygen(): String

    /** `ok`, pk hash, auth (hex), vault, tokens, key record (base58); or `err` and a sentence. */
    @JvmStatic
    external fun fastIds(program: String, pk: String, vaultId: String, salt: String): String

    /** Falcon signature (hex) over the vault's spend message; or `err` and a sentence. */
    @JvmStatic
    external fun fastSign(sk: String, program: String, vault: String, nonce: Long, dest: String, amount: Long): String

    /** Falcon signature (hex) over an agent's rules; [providers] comma-separated. Or `err` and a sentence. */
    @JvmStatic
    external fun fastGrantSign(sk: String, program: String, vault: String, nonce: Long, agent: String, cap: Long, window: Long, expiry: Long, providers: String): String

    /** Falcon signature (hex) revoking [agent] on [vault]; or `err` and a sentence. */
    @JvmStatic
    external fun fastRevokeSign(sk: String, program: String, vault: String, nonce: Long, agent: String): String

    /**
     * The smallest note the pool can still pay out with [relayerFee]: an exit
     * spends one whole note and the recipient must get the pool's minimum
     * after both fees. 0 when [poolData] can't be read.
     */
    @JvmStatic
    external fun minNote(poolData: ByteArray, relayerFee: Long): Long

    /**
     * A merchant's charge of [fiatCents] in [cur] at [rateMicro] (that
     * currency per USDC × 1e6): lines `ok`, the `vineland:charge?` URI, the
     * USDC asked; or `err` and a sentence.
     */
    @JvmStatic
    external fun chargeMake(to: String, fiatCents: Long, cur: String, rateMicro: Long, refHex: String, name: String): String

    /** Lines `ok`, to, fiat cents, currency, USDC, ref (hex), name; or `err` and a sentence. */
    @JvmStatic
    external fun chargeParse(uri: String): String

    /**
     * The customer's check against its own CoinGecko table, before any
     * signature: lines `ok`, USDC to pay, `ok`|`warn` (peg); or `err` and a
     * sentence (stale table, USDC off its peg, merchant over 1% above).
     */
    @JvmStatic
    external fun chargeCheck(uri: String, rateMicro: Long, usdMicro: Long, ageS: Long): String

    /** "ata" (owner, mint) or "leaf" (program, pool, index); empty on bad input. */
    @JvmStatic
    external fun address(kind: String, a: String, b: String, index: Int): String
}
