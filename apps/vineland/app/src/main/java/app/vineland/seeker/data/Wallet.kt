package app.vineland.seeker.data

import androidx.activity.ComponentActivity
import com.solanamobile.seekerconnect.DappIdentity
import com.solanamobile.seekerconnect.SeekerConnect
import com.solanamobile.seekerconnect.SeekerConnectConfig
import com.solanamobile.seekerconnect.SeekerConnectException
import com.solanamobile.seekerconnect.SeekerSignAndSendOptions
import com.solanamobile.seekerconnect.android.MwaSeekerLink
import com.solanamobile.seekerconnect.android.SharedPreferencesAuthorizationCache
import com.solanamobile.seekerconnect.compose.SeekerConnectDialogState

/**
 * The person's own wallet (Seed Vault on the Seeker) through Seeker Connect,
 * the template's wallet layer over Mobile Wallet Adapter. Plan 6, decision 4:
 * it is asked to sign the Shield (the deposit and the inserts that fold it)
 * and nothing else; Fast and Private payments never open it.
 *
 * Built in onCreate; [dialogs] must be rendered by the activity
 * (`SeekerConnectDialogs(wallet.dialogs)`).
 */
class Wallet(private val activity: ComponentActivity) {
    private companion object {
        val IDENTITY = DappIdentity("Vineland", "https://vineland.app", "favicon.ico")
        const val CHAIN = "solana:devnet"
        const val NO_WALLET_URI = "https://vineland.app/no-wallet"
    }

    val dialogs = SeekerConnectDialogState()

    private val cache = SharedPreferencesAuthorizationCache(activity.application)

    /**
     * Seeker Connect opens the Seeker's own wallet on a first connect (its
     * firstConnectWalletBaseUri defaults to https://connect.solanamobile.com).
     * With [seekerWallet] false it is an https URI no wallet handles (MWA
     * requires https), so Seeker Connect finds no wallet for it and sends the
     * bare solana-wallet: intent: Android opens the wallet the person picks
     * or set as default. Later requests go to the wallet that
     * connected (Seeker Connect stores its base URI with the authorization).
     */
    private fun client(seekerWallet: Boolean) = SeekerConnect(
        if (seekerWallet) SeekerConnectConfig(identity = IDENTITY, chain = CHAIN)
        else SeekerConnectConfig(identity = IDENTITY, chain = CHAIN, firstConnectWalletBaseUri = NO_WALLET_URI),
        MwaSeekerLink(activity.application),
        cache,
        dialogs,
    )

    private var seeker = client(seekerWallet = true)

    sealed interface Outcome {
        data class Connected(val address: String) : Outcome
        data class Failed(val reason: String) : Outcome
    }

    suspend fun connect(seekerWallet: Boolean = true): Outcome = try {
        seeker = client(seekerWallet)
        val auth = seeker.connect(activity)
        val address = auth.accounts.firstOrNull()?.address
        if (address.isNullOrEmpty()) Outcome.Failed("The wallet connected but shared no account.") else Outcome.Connected(address)
    } catch (e: SeekerConnectException) {
        Outcome.Failed("The wallet did not connect (${e.code}).")
    } catch (e: Exception) {
        Outcome.Failed(e.message ?: "The wallet did not connect.")
    }

    /**
     * One wallet request, one batch: [txs] are signed and sent, each
     * confirmed before the next goes out. Refuses unless the wallet signs as
     * [expect]: the plan named that account as the payer. Never throws.
     */
    suspend fun signAndSend(expect: String, txs: List<ByteArray>): Outcome {
        return try {
            val current = seeker.authorization.value?.accounts?.firstOrNull()?.address
                ?: seeker.connect(activity).accounts.firstOrNull()?.address
            if (current != expect) return Outcome.Failed("The wallet is on a different account than the one connected here.")
            seeker.signAndSendTransactions(
                activity, txs,
                SeekerSignAndSendOptions(null, "confirmed", false, null, true),
            )
            Outcome.Connected(expect)
        } catch (e: SeekerConnectException) {
            Outcome.Failed("The wallet didn't send it (${e.code}).")
        } catch (e: Exception) {
            Outcome.Failed(e.message ?: "The wallet session ended.")
        }
    }

    /**
     * Plan 8: a second client on mainnet with its own authorization, sent to
     * the wallet that connected on devnet. It only signs (Jupiter lands the
     * transaction), so it never broadcasts anything itself.
     */
    private val mainnetCache = SharedPreferencesAuthorizationCache(activity.application, "vineland.mwa.mainnet")
    private fun mainnet() = SeekerConnect(
        SeekerConnectConfig(
            identity = IDENTITY, chain = "solana:mainnet",
            // The wallet that connected here on devnet. A wallet that gave no
            // base URI (Solflare) must not fall back to Seeker Connect's default,
            // which always opens the Seeker wallet: the bare intent opens the
            // person's own wallet instead.
            firstConnectWalletBaseUri = seeker.authorization.value?.walletUriBase ?: NO_WALLET_URI,
        ),
        MwaSeekerLink(activity.application),
        mainnetCache,
        dialogs,
    )

    sealed interface Signed {
        data class Ok(val tx: ByteArray) : Signed
        data class Failed(val reason: String) : Signed
    }

    /** The wallet signs [tx] on mainnet as [expect]; nothing is sent. Never throws. */
    suspend fun signMainnet(expect: String, tx: ByteArray): Signed = try {
        var main = mainnet()
        // A mainnet authorization for another account (the wrong wallet picked
        // once) is dropped and asked again, never kept forever.
        val cached = main.authorization.value?.accounts?.firstOrNull()?.address
        if (cached != null && cached != expect) { runCatching { mainnetCache.clear() }; main = mainnet() }
        val current = main.authorization.value?.accounts?.firstOrNull()?.address
            ?: main.connect(activity).accounts.firstOrNull()?.address
        if (current != expect) Signed.Failed("The wallet is on a different account than the one connected here.")
        else main.signTransactions(activity, listOf(tx)).firstOrNull()?.let { Signed.Ok(it) } ?: Signed.Failed("The wallet returned nothing to send.")
    } catch (e: SeekerConnectException) {
        Signed.Failed("The wallet didn't sign it (${e.code}).")
    } catch (e: Exception) {
        Signed.Failed(e.message ?: "The wallet session ended.")
    }

    suspend fun disconnect() = runCatching { seeker.disconnect() }.also { runCatching { mainnetCache.clear() } }
}
