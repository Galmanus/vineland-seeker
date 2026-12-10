package app.vineland.seeker.data

import android.util.Log
import app.vineland.seeker.Native
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/**
 * Pay Private (STARK): one note is spent per payment. The phone proves, a
 * relayer verifies on Solana and settles. Write-ahead as in Shield: before
 * the relayer sees anything, the spent note is marked SPENDING and the change
 * note is stored as CHANGE, so a crash at any point loses nothing; the chain
 * (the nullifier record, the change leaf) settles both later.
 */
class Payer(private val notes: NoteStore) {
    data class Quote(val relayerToken: String, val relayerFee: Long, val bps: Int) {
        /** What the recipient gets from a payment of [micro]. */
        fun receives(micro: Long): Long = (micro - relayerFee) - (micro - relayerFee) * bps / 10_000
    }

    sealed interface Progress {
        data object Proving : Progress
        /** The relayer took the payment and is finishing one before it. */
        data object Queued : Progress
        data class Relaying(val phase: String, val done: Int, val total: Int) : Progress
    }

    sealed interface Result {
        data class Paid(val micro: Long, val receives: Long, val setSize: Int, val sig: String) : Result
        data class Failed(val reason: String) : Result
    }

    suspend fun quote(): Quote {
        val info = Relayer.info()
        // The relayer names its own fee and the proof binds whatever it says:
        // a relayer asking more than this is refused, not paid.
        require(info.fee <= MAX_RELAYER_FEE_MICRO) {
            "The relayer asks ${formatUsdc(info.fee)} USDC per payment; this app pays a relayer at most ${formatUsdc(MAX_RELAYER_FEE_MICRO)}."
        }
        val pool = Devnet.accountData(Devnet.POOL) ?: error("no pool")
        return Quote(info.relayerToken, info.fee, Devnet.feeBps(pool))
    }

    /** Confirmed, filed notes, largest first. */
    suspend fun spendable(): List<Note> {
        val inserted = treeInserted() ?: return emptyList()
        return withContext(Dispatchers.IO) { notes.load() }
            .filter { it.status == Note.CONFIRMED && it.leafIndex < inserted }
            .sortedByDescending { it.micro }
    }

    /** [recipientToken] empty pays [to]'s USDC account; otherwise that token account (Move to Fast). */
    suspend fun pay(to: String, micro: Long, q: Quote, recipientToken: String = "", on: (Progress) -> Unit): Result {
        on(Progress.Proving)
        val note = spendable().filter { it.micro >= micro }.minByOrNull { it.micro }
            ?: return Result.Failed("No single note holds ${formatUsdc(micro)} USDC; a payment spends one note.")
        val lines = try {
            val pool = Devnet.accountData(Devnet.POOL) ?: return Result.Failed("The private pool isn't on devnet.")
            val tree = Devnet.accountData(Devnet.TREE) ?: return Result.Failed("The pool's tree isn't on devnet.")
            val leaves = Devnet.leaves() ?: return Result.Failed("Couldn't read every leaf of the pool. Try again.")
            withContext(Dispatchers.Default) {
                Native.payProve(
                    Devnet.VALUE_POOL, Devnet.POOL, pool, tree, leaves,
                    note.secretHex, note.micro, note.leafIndex.toInt(), to, recipientToken, q.relayerToken, q.relayerFee, micro,
                )
            }.lines().filter { it.isNotEmpty() }
        } catch (e: Exception) {
            return Result.Failed("Devnet didn't answer. Nothing was sent.")
        }
        if (lines.firstOrNull() != "ok") return Result.Failed(lines.getOrNull(1) ?: "The prover failed.")
        val (changeSecret, changeValue, changeLeaf, _, spentPda, setSize) = lines.subList(1, 7).let { Six(it) }
        val body = lines[7]
        Log.i(TAG, "proved: set $setSize, body ${body.length} chars")

        val now = System.currentTimeMillis()
        withContext(Dispatchers.IO) {
            notes.update { all ->
                all.map { if (it == note) it.copy(status = Note.SPENDING, nullifierPda = spentPda, createdMs = now) else it } +
                    listOfNotNull(
                        Note(changeSecret, changeValue.toLong(), -1, changeLeaf, Note.CHANGE, now, spentPda).takeIf { changeValue.toLong() > 0 },
                    )
            }
        }
        val id = try {
            Relayer.pay(body)
        } catch (e: Exception) {
            undo(spentPda)
            return Result.Failed(e.message ?: "The relayer didn't answer. Nothing was spent.")
        }
        Log.i(TAG, "relayer job $id")
        on(Progress.Queued)
        var silent = 0
        while (true) {
            delay(1_500)
            val j = runCatching { Relayer.job(id) }.getOrNull()
            if (j == null) {
                // The relayer is gone (stopped, or restarted and forgot the
                // job). Two minutes without an answer: give the note back
                // unless its nullifier is on chain.
                if (++silent < 80) continue
                restoreIfUnspent(spentPda)
                return Result.Failed("Lost the relayer. Your USDC is still in the pool.")
            }
            silent = 0
            when (j.state) {
                "done" -> {
                    reconcile()
                    return Result.Paid(micro, q.receives(micro), setSize.toInt(), j.sig)
                }
                "failed" -> {
                    Log.i(TAG, "relayer failed: ${j.error}")
                    restoreIfUnspent(spentPda)
                    return Result.Failed("The payment didn't go through. Your USDC is still in the pool.")
                }
                else -> on(if (j.total > 0) Progress.Relaying(j.phase, j.done, j.total) else Progress.Queued)
            }
        }
    }

    /**
     * SPENDING notes whose nullifier record exists are gone; their CHANGE
     * becomes confirmed once its leaf is in the pool. A SPENDING note whose
     * nullifier never appeared after 15 minutes is restored (its relayer
     * died). Restoring early cannot double-spend: if a late settle lands, the
     * nullifier is on chain and any second proof of the note is refused.
     */
    suspend fun reconcile() = withContext(Dispatchers.IO) {
        val all = notes.load()
        val spending = all.filter { it.status == Note.SPENDING }
        val changes = all.filter { it.status == Note.CHANGE }
        if (spending.isEmpty() && changes.isEmpty()) return@withContext
        val spent = spending.filter { runCatching { Devnet.accountData(it.nullifierPda) != null }.getOrDefault(false) }.map { it.nullifierPda }.toSet()
        val stale = spending.filter { it.nullifierPda !in spent && System.currentTimeMillis() - it.createdMs > 900_000 }.map { it.nullifierPda }.toSet()
        val leafIndex = HashMap<String, Long>()
        if (changes.isNotEmpty()) {
            val leaves = runCatching { Devnet.leaves() }.getOrNull()
            if (leaves != null) for (i in 0 until leaves.size / 32) leafIndex[bytesToHex(leaves.copyOfRange(32 * i, 32 * i + 32))] = i.toLong()
        }
        notes.update { cur ->
            cur.mapNotNull { n ->
                when {
                    n.status == Note.SPENDING && n.nullifierPda in spent -> null
                    n.status == Note.SPENDING && n.nullifierPda in stale -> n.copy(status = Note.CONFIRMED, nullifierPda = "")
                    n.status == Note.CHANGE && n.nullifierPda in stale -> null
                    n.status == Note.CHANGE && leafIndex[n.leafHex] != null -> n.copy(status = Note.CONFIRMED, leafIndex = leafIndex[n.leafHex]!!, nullifierPda = "")
                    else -> n
                }
            }
        }
    }

    /** The relayer gave up: the note is ours again unless its nullifier
     *  record is on chain (then the payment did land, and reconcile files it). */
    private suspend fun restoreIfUnspent(spentPda: String) {
        val spent = withContext(Dispatchers.IO) { runCatching { Devnet.accountData(spentPda) != null }.getOrNull() }
        if (spent == false) undo(spentPda) else reconcile()
    }

    /** The relayer refused before doing anything: the note is still ours. */
    private suspend fun undo(spentPda: String) = withContext(Dispatchers.IO) {
        notes.update { cur ->
            cur.mapNotNull { n ->
                when {
                    n.status == Note.SPENDING && n.nullifierPda == spentPda -> n.copy(status = Note.CONFIRMED, nullifierPda = "")
                    n.status == Note.CHANGE && n.nullifierPda == spentPda -> null
                    else -> n
                }
            }
        }
    }

    private suspend fun treeInserted(): Long? {
        val t = runCatching { Devnet.accountData(Devnet.TREE) }.getOrNull() ?: return null
        val at = 8 + 127 * 32 + 128 * 32 + 128 * 4 + 32
        if (t.size < at + 4) return null
        return (0..3).fold(0L) { v, i -> v or ((t[at + i].toLong() and 0xff) shl (8 * i)) }
    }

    private class Six(l: List<String>) {
        val a = l[0]; val b = l[1]; val c = l[2]; val d = l[3]; val e = l[4]; val f = l[5]
        operator fun component1() = a
        operator fun component2() = b
        operator fun component3() = c
        operator fun component4() = d
        operator fun component5() = e
        operator fun component6() = f
    }

    private companion object {
        const val TAG = "vineland"
    }
}

/** The most this app pays a relayer per Private payment (the public relayer asks 0.10). */
const val MAX_RELAYER_FEE_MICRO = 1_000_000L
