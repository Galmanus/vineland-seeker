package app.vineland.seeker.data

import android.util.Log
import app.vineland.seeker.Native
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

fun hexToBytes(h: String): ByteArray = ByteArray(h.length / 2) { h.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
fun bytesToHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

/**
 * Shield, end to end: plan in the Rust core, write the note ahead, one wallet
 * session (deposit, wait for it to land, then the inserts that fold it), and
 * reconcile against the chain. The chain is the only judge of whether a note
 * exists: a note becomes confirmed when the pool's LeafRecord at its index
 * holds its leaf, and is dropped when another leaf took that index or its
 * deposit can no longer land.
 */
class Shielder(private val notes: NoteStore, private val wallet: Wallet, private val list: String) {
    enum class Step { Checking, ApproveDeposit, Landing, ApproveFold, Folding }

    sealed interface Result {
        data class Done(val micro: Long, val folded: Boolean) : Result
        data class Failed(val reason: String) : Result
    }

    suspend fun shield(owner: String, micro: Long, onStep: (Step) -> Unit): Result =
        run(owner, micro) { Log.i(TAG, "step $it"); onStep(it) }.also { Log.i(TAG, "result $it") }

    private suspend fun run(owner: String, micro: Long, onStep: (Step) -> Unit): Result {
        onStep(Step.Checking)
        val plan = try {
            val pool = Devnet.accountData(Devnet.POOL) ?: return Result.Failed("The private pool isn't on devnet.")
            val tree = Devnet.accountData(Devnet.TREE) ?: return Result.Failed("The pool's tree isn't on devnet.")
            val screening = Devnet.accountData(Devnet.SCREENING) ?: return Result.Failed("The pool has no sanctions list yet.")
            val bh = Devnet.latestBlockhash()
            withContext(Dispatchers.Default) {
                Native.shieldPlan(Devnet.VALUE_POOL, Devnet.POOL, pool, tree, screening, owner, micro, bh, list)
            }.lines().filter { it.isNotEmpty() }
        } catch (e: Exception) {
            return Result.Failed("Devnet didn't answer. Nothing was sent.")
        }
        if (plan.firstOrNull() != "ok") return Result.Failed(plan.getOrNull(1) ?: "The plan failed.")
        val (secret, _, leaf, index) = plan.subList(1, 5)
        val deposit = hexToBytes(plan[5])
        val note = Note(secret, micro, index.toLong(), leaf, Note.PENDING, System.currentTimeMillis())
        withContext(Dispatchers.IO) { notes.update { it + note } }

        onStep(Step.ApproveDeposit)
        val sent = wallet.signAndSend(owner, listOf(deposit))
        Log.i(TAG, "deposit session: $sent")
        onStep(Step.Landing)
        val landed = awaitLeaf(note, if (sent is Wallet.Outcome.Failed) 8_000 else 60_000)
        reconcile()
        if (!landed) {
            return Result.Failed((sent as? Wallet.Outcome.Failed)?.reason ?: "The deposit didn't land. No USDC moved.")
        }
        withContext(Dispatchers.IO) { notes.update { all -> all.map { if (it.leafHex == leaf) it.copy(status = Note.CONFIRMED) else it } } }

        // Second session: file the note in the tree (moves no money).
        val fold = runCatching { foldTxs(owner) }.getOrElse { return Result.Done(micro, false) }
        Log.i(TAG, "deposit landed; ${fold.size} inserts to sign")
        if (fold.isNotEmpty()) {
            onStep(Step.ApproveFold)
            val filed = wallet.signAndSend(owner, fold)
            Log.i(TAG, "fold session: $filed")
            if (filed is Wallet.Outcome.Failed) return Result.Done(micro, false)
        }
        onStep(Step.Folding)
        return Result.Done(micro, awaitFolded(index.toLong(), 60_000))
    }

    /** True when a confirmed note sits at an index the tree has not folded yet. */
    suspend fun unfolded(): Boolean {
        val top = withContext(Dispatchers.IO) { notes.load() }.filter { it.status == Note.CONFIRMED }.maxOfOrNull { it.leafIndex } ?: return false
        return treeInserted()?.let { it <= top } ?: false
    }

    /** Sign the inserts still owed (one wallet session), then wait for the fold. Null on success, else why not. */
    suspend fun finish(owner: String): String? {
        val txs = try { foldTxs(owner) } catch (e: Exception) { return "Devnet didn't answer. Try again." }
        Log.i(TAG, "finish: ${txs.size} inserts")
        if (txs.isEmpty()) return null
        val sent = wallet.signAndSend(owner, txs)
        Log.i(TAG, "finish wallet session: $sent")
        if (sent is Wallet.Outcome.Failed) return "The wallet didn't send it: ${sent.reason}"
        val top = withContext(Dispatchers.IO) { notes.load() }.maxOfOrNull { it.leafIndex } ?: return null
        return if (awaitFolded(top, 60_000)) null else "Sent, but devnet hasn't folded it yet. Try again in a minute."
    }

    private suspend fun treeInserted(): Long? {
        val t = runCatching { Devnet.accountData(Devnet.TREE) }.getOrNull() ?: return null
        if (t.size < TREE_INSERTED + 4) return null
        return (0..3).fold(0L) { v, i -> v or ((t[TREE_INSERTED + i].toLong() and 0xff) shl (8 * i)) }
    }

    /** Settle every pending note against the chain. Safe to call any time. */
    suspend fun reconcile() = withContext(Dispatchers.IO) {
        val pending = notes.load().filter { it.status == Note.PENDING }
        if (pending.isEmpty()) return@withContext
        val verdict = pending.associateWith { n ->
            val rec = runCatching { Devnet.accountData(leafAddress(n.leafIndex)) }.getOrElse { return@associateWith Note.PENDING }
            when {
                rec != null && rec.size >= 72 && bytesToHex(rec.copyOfRange(40, 72)) == n.leafHex -> Note.CONFIRMED
                rec != null -> DROP
                // A deposit's blockhash expires in about a minute; after this
                // it can never land, so the secret guards nothing.
                System.currentTimeMillis() - n.createdMs > 150_000 -> DROP
                else -> Note.PENDING
            }
        }
        notes.update { all ->
            all.mapNotNull { n ->
                when (verdict[n]) {
                    null -> n
                    DROP -> null
                    else -> n.copy(status = verdict[n]!!)
                }
            }
        }
    }

    private fun leafAddress(index: Long) = Native.address("leaf", Devnet.VALUE_POOL, Devnet.POOL, index.toInt())

    private suspend fun awaitLeaf(n: Note, timeoutMs: Long): Boolean {
        val until = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < until) {
            val rec = runCatching { Devnet.accountData(leafAddress(n.leafIndex)) }.getOrNull()
            if (rec != null) return rec.size >= 72 && bytesToHex(rec.copyOfRange(40, 72)) == n.leafHex
            delay(1_200)
        }
        return false
    }

    private suspend fun foldTxs(owner: String): List<ByteArray> {
        val pool = Devnet.accountData(Devnet.POOL) ?: return emptyList()
        val tree = Devnet.accountData(Devnet.TREE) ?: return emptyList()
        val out = withContext(Dispatchers.Default) {
            Native.foldPlan(Devnet.VALUE_POOL, Devnet.POOL, pool, tree, owner, Devnet.latestBlockhash())
        }.lines().filter { it.isNotEmpty() }
        check(out.firstOrNull() == "ok") { out.getOrNull(1) ?: "The fold plan failed." }
        return out.drop(1).map(::hexToBytes)
    }

    /** True once the tree has folded the leaf at [index]. */
    private suspend fun awaitFolded(index: Long, timeoutMs: Long): Boolean {
        val until = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < until) {
            if ((treeInserted() ?: -1) > index) return true
            delay(1_500)
        }
        return false
    }

    private companion object {
        const val DROP = "drop"
        const val TAG = "vineland"
        /** `Tree`: discriminator, filled[127][32], roots[128][32], root_sizes[128] u32, node[32], inserted u32. */
        const val TREE_INSERTED = 8 + 127 * 32 + 128 * 32 + 128 * 4 + 32
    }
}
