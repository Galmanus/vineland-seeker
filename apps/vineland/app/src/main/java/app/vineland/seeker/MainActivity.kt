package app.vineland.seeker

import app.vineland.seeker.data.TokenPay
import app.vineland.seeker.ui.TokenRouteUi
import androidx.lifecycle.repeatOnLifecycle
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.content.ComponentName
import android.nfc.NdefMessage
import android.nfc.NfcAdapter
import android.nfc.cardemulation.CardEmulation
import android.nfc.tech.Ndef
import android.os.Bundle
import android.os.Parcelable
import app.vineland.seeker.data.Charge
import app.vineland.seeker.nfc.ChargeTagService
import app.vineland.seeker.ui.ChargeScreen
import app.vineland.seeker.ui.AgentScreen
import app.vineland.seeker.ui.TapScreen
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import com.solanamobile.seekerconnect.compose.SeekerConnectDialogs
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.edit
import android.content.Intent
import android.net.Uri
import app.vineland.seeker.data.ActivityLog
import app.vineland.seeker.data.Devnet
import app.vineland.seeker.data.Entry
import app.vineland.seeker.data.PriceTable
import app.vineland.seeker.data.Relayer
import app.vineland.seeker.data.formatUsdc
import app.vineland.seeker.data.FastVault
import app.vineland.seeker.data.NoteStore
import app.vineland.seeker.data.Payer
import app.vineland.seeker.data.Shielder
import app.vineland.seeker.data.Wallet
import app.vineland.seeker.ui.HomeScreen
import app.vineland.seeker.ui.HomeState
import app.vineland.seeker.ui.Noir
import app.vineland.seeker.ui.PayKind
import app.vineland.seeker.ui.PayScreen
import app.vineland.seeker.ui.PayingScreen
import app.vineland.seeker.ui.SendRoute
import app.vineland.seeker.ui.ProvingScreen
import app.vineland.seeker.ui.ShieldScreen
import app.vineland.seeker.ui.WelcomeScreen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var wallet: Wallet

    /** A `vineland:charge?` URI just read by NFC (reader mode or a tag intent). */
    val tapped = mutableStateOf<String?>(null)
    private var readerOn = false
    private var tagOn = false
    private var resumed = false

    private val reader = NfcAdapter.ReaderCallback { tag ->
        val uri = runCatching {
            Ndef.get(tag)?.let { n -> n.connect(); try { chargeIn(n.ndefMessage) } finally { n.close() } }
        }.getOrNull()
        if (uri != null) runOnUiThread { tapped.value = uri }
    }

    /** Customer screens read tags; the Charge screen is one (HCE). Never both. */
    fun nfcMode(read: Boolean, tag: Boolean) {
        readerOn = read
        tagOn = tag
        if (resumed) applyNfc()
    }

    private fun applyNfc() {
        val a = NfcAdapter.getDefaultAdapter(this) ?: return
        runCatching {
            if (readerOn) a.enableReaderMode(this, reader, NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B, null)
            else a.disableReaderMode(this)
        }
        runCatching {
            val ce = CardEmulation.getInstance(a)
            if (tagOn) ce.setPreferredService(this, ComponentName(this, ChargeTagService::class.java)) else ce.unsetPreferredService(this)
        }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        applyNfc()
    }

    override fun onPause() {
        resumed = false
        NfcAdapter.getDefaultAdapter(this)?.let { a ->
            runCatching { a.disableReaderMode(this) }
            runCatching { CardEmulation.getInstance(a).unsetPreferredService(this) }
        }
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        fromIntent(intent)
    }

    /** A charge tag read while Vineland wasn't reading, or a charge link, opens here. */
    private fun fromIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) {
            intent.dataString?.takeIf { it.startsWith(CHARGE) }?.let { tapped.value = it }
            return
        }
        if (intent?.action != NfcAdapter.ACTION_NDEF_DISCOVERED) return
        @Suppress("DEPRECATION")
        val msgs = intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)?.filterIsInstance<NdefMessage>().orEmpty()
        (msgs.firstNotNullOfOrNull { chargeIn(it) } ?: intent.dataString?.takeIf { it.startsWith(CHARGE) })?.let { tapped.value = it }
    }

    /** NFC off or absent: say so where tapping is expected (null = ready). */
    fun nfcState(): String? {
        val a = NfcAdapter.getDefaultAdapter(this) ?: return "This phone has no NFC."
        return if (a.isEnabled) null else "NFC is off. Turn it on in Settings to tap."
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        wallet = Wallet(this)
        fromIntent(intent)
        val prefs = getSharedPreferences("vineland", MODE_PRIVATE)
        val notes = NoteStore(this)
        // The pool's published list ships with the app (docs/sanctions); the
        // core refuses to shield unless it hashes to the on-chain list_hash.
        val list = assets.open("devnet-demo-list.txt").bufferedReader().use { it.readText() }
        val shielder = Shielder(notes, wallet, list)
        val payer = Payer(notes)
        val fast = FastVault(this)
        val log = ActivityLog(this)
        val listSize = list.lines().count { it.isNotBlank() }
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(background = Noir.Night, surface = Noir.Seam, primary = Noir.Gold, onSurface = Noir.Bone)) {
                VinelandApp(this, wallet, prefs, notes, shielder, payer, fast, log, listSize, setSecure = { on ->
                    if (on) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                })
                SeekerConnectDialogs(wallet.dialogs)
            }
        }
    }
}

const val CHARGE = "vineland:charge?"

/** The first charge link in [text] (a shared message holds one among words), or null. */
fun chargeLinkIn(text: String?): String? =
    text?.split(Regex("\\s+"))?.firstOrNull { it.startsWith(CHARGE) }

private fun chargeIn(msg: NdefMessage?): String? =
    msg?.records?.firstNotNullOfOrNull { r -> runCatching { r.toUri()?.toString() }.getOrNull()?.takeIf { it.startsWith(CHARGE) } }

private enum class Screen { Welcome, Home, Pay, Paying, Shield, Proving, Charge, Tap, Agent }

@Composable
private fun VinelandApp(host: MainActivity, wallet: Wallet, prefs: SharedPreferences, notes: NoteStore, shielder: Shielder, payer: Payer, fast: FastVault, log: ActivityLog, listSize: Int, setSecure: (Boolean) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var address by rememberSaveable { mutableStateOf(prefs.getString("address", null)) }
    var screen by rememberSaveable { mutableStateOf(if (address == null) Screen.Welcome else Screen.Home) }
    var connecting by remember { mutableStateOf(false) }
    var connectError by remember { mutableStateOf<String?>(null) }

    var privateMicro by remember { mutableStateOf<Long?>(null) }
    var notesError by remember { mutableStateOf<String?>(null) }
    var lamports by remember { mutableStateOf<Long?>(null) }
    var starter by remember { mutableStateOf<String?>(null) }
    var starterFailed by remember { mutableStateOf(false) }
    var genesis by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(address) { genesis = address?.let { a -> runCatching { app.vineland.seeker.data.SeekerGenesis.of(a) }.getOrNull() } }
    var poolLive by remember { mutableStateOf<Boolean?>(null) }
    var netError by remember { mutableStateOf<String?>(null) }
    var refresh by remember { mutableIntStateOf(0) }
    var unfolded by remember { mutableStateOf(false) }
    var finishing by remember { mutableStateOf(false) }
    var finishError by remember { mutableStateOf<String?>(null) }
    var largestNote by remember { mutableStateOf<Long?>(null) }
    var quote by remember { mutableStateOf<Payer.Quote?>(null) }
    var quoteError by remember { mutableStateOf<String?>(null) }
    var payProgress by remember { mutableStateOf<Payer.Progress?>(null) }
    var payResult by remember { mutableStateOf<Payer.Result?>(null) }
    var payKind by remember { mutableStateOf(PayKind.Private) }
    var fastMicro by remember { mutableStateOf<Long?>(null) }
    var prices by remember { mutableStateOf<PriceTable?>(null) }
    // While Vineland is on screen, keep the CoinGecko table fresh (the relayer
    // caches it 60 s; a charge needs one younger than 10 minutes).
    val lifecycle = androidx.lifecycle.compose.LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.RESUMED) {
            while (true) {
                kotlinx.coroutines.delay(60_000)
                prices = runCatching { Relayer.prices() }.getOrNull() ?: prices
            }
        }
    }
    var activity by remember { mutableStateOf<List<Entry>>(emptyList()) }
    var currency by remember { mutableStateOf(prefs.getString("currency", null)) }
    var charge by remember { mutableStateOf<Charge?>(null) }
    // Plan 8: the "Any token" route of the charge on screen.
    val tokenPay = remember { TokenPay(wallet) }
    var tokenUi by remember { mutableStateOf(TokenRouteUi()) }
    LaunchedEffect(charge?.uri) { tokenUi = TokenRouteUi() }
    var tapError by remember { mutableStateOf<String?>(null) }
    // Home's "send to my wallet": which balance it comes out of; null is an ordinary payment.
    var withdraw by remember { mutableStateOf<SendRoute?>(null) }

    // Read tags on the customer's screens; be a tag on Charge.
    LaunchedEffect(screen) {
        host.nfcMode(read = screen in setOf(Screen.Home, Screen.Pay, Screen.Tap), tag = screen == Screen.Charge)
    }
    // A charge read by NFC: checked against this phone's own CoinGecko
    // table, refused if already paid, then Pay opens on it.
    val tappedUri = host.tapped.value
    LaunchedEffect(tappedUri) {
        val uri = tappedUri ?: return@LaunchedEffect
        if (address == null) return@LaunchedEffect
        // Clearing `tapped` restarts this effect; the work runs in the screen's
        // scope so that restart can't cancel it halfway (09/12: a cold start
        // cancelled the price fetch and the charge was checked with no table).
        scope.launch {
        host.tapped.value = null
        if (prices == null) prices = runCatching { Relayer.prices() }.getOrNull()
        Charge.read(uri, prices).onSuccess { c ->
            if (c.ref in prefs.getStringSet("paid_refs", emptySet()).orEmpty()) {
                tapError = "You already paid this charge."
                screen = Screen.Tap
            } else {
                tapError = null
                charge = c
                screen = Screen.Pay
            }
        }.onFailure {
            tapError = it.message ?: "That charge couldn't be read."
            screen = Screen.Tap
        }
        }
    }
    val country = remember {
        (ctx.getSystemService(Context.TELEPHONY_SERVICE) as? android.telephony.TelephonyManager)
            ?.let { tm -> tm.networkCountryIso.takeIf { it.isNotBlank() } ?: tm.simCountryIso }
    }
    /** Keep what the app saw succeed, newest first, sealed on this phone. */
    fun record(kind: Entry.Kind, r: Payer.Result?, note: String = "") {
        if (r !is Payer.Result.Paid) return
        val micro = if (kind == Entry.Kind.Moved) r.receives else r.micro
        val e = Entry(kind, micro, r.setSize, r.sig, System.currentTimeMillis(), note)
        scope.launch { withContext(Dispatchers.IO) { runCatching { log.add(e) } }; activity = listOf(e) + activity }
    }

    LaunchedEffect(address, refresh) {
        val a = address ?: return@LaunchedEffect
        runCatching { shielder.reconcile() }
        runCatching { payer.reconcile() }
        largestNote = runCatching { payer.spendable().firstOrNull()?.micro ?: 0L }.getOrNull()
        unfolded = runCatching { shielder.unfolded() }.getOrDefault(false)
        withContext(Dispatchers.IO) { runCatching { notes.balance() } }
            .onSuccess { privateMicro = it; notesError = null }
            .onFailure { privateMicro = null; notesError = "Your notes can't be read on this phone." }
        activity = withContext(Dispatchers.IO) { log.load() }
        prices = runCatching { Relayer.prices() }.getOrNull() ?: prices
        if (currency == null) currency = prices?.localCurrency(country)
        fastMicro = runCatching { fast.state().micro }.onFailure { android.util.Log.i("vineland", "fast: ${it.message}") }.getOrNull()
        netError = null
        runCatching {
            lamports = Devnet.lamports(a)
            poolLive = Devnet.isDeployed(Devnet.VALUE_POOL)
        }.onFailure { netError = "Devnet didn't answer." }
    }

    LaunchedEffect(screen) {
        if (screen == Screen.Pay) {
            quoteError = null
            runCatching { payer.quote() }
                .onSuccess { quote = it }
                .onFailure { quote = null; quoteError = "The relayer isn't reachable. Private payments need it to reach Solana." }
        }
    }

    BackHandler(screen in setOf(Screen.Pay, Screen.Shield, Screen.Proving, Screen.Charge, Screen.Tap, Screen.Agent)) { charge = null; withdraw = null; screen = Screen.Home }

    AnimatedContent(screen, transitionSpec = { fadeIn(tween(240)) togetherWith fadeOut(tween(160)) }, label = "screen") { s ->
        when (s) {
            Screen.Welcome -> {
                val connect = { seekerWallet: Boolean ->
                    connecting = true
                    connectError = null
                    scope.launch {
                        when (val o = wallet.connect(seekerWallet)) {
                            is Wallet.Outcome.Connected -> {
                                prefs.edit { putString("address", o.address) }
                                address = o.address
                                screen = Screen.Home
                            }
                            is Wallet.Outcome.Failed -> connectError = o.reason
                        }
                        connecting = false
                    }
                    Unit
                }
                WelcomeScreen(connecting, connectError, onConnect = { connect(true) }, onConnectOther = { connect(false) })
            }
            Screen.Home -> HomeScreen(
                HomeState(address.orEmpty(), privateMicro, lamports, poolLive, notesError, netError, unfolded, finishing, finishError, fastMicro, largestNote, prices, activity, currency, starter, genesis, starterFailed),
                onStarter = {
                    val a = address
                    if (a != null && (starter == null || starterFailed)) {
                        starter = ""; starterFailed = false
                        scope.launch {
                            // Open the Fast vault first, so the kit can fill it too: a
                            // judge can pay in seconds, before any proof is made.
                            val vault = runCatching { fast.ensure().vault }.getOrNull()
                            val got = runCatching { Relayer.starter(a, vault) }
                            starterFailed = got.isFailure
                            starter = got.fold(
                                { (usdc, inFast) ->
                                    if (inFast > 0) "Test funds sent: SOL for fees, ${formatUsdc(usdc)} USDC in your wallet and ${formatUsdc(inFast)} USDC in Fast. Tap Pay to try it, or Shield to go private."
                                    else "Test funds sent: SOL for fees and ${formatUsdc(usdc)} USDC. Tap Shield to start."
                                },
                                {
                                    (it.message?.replaceFirstChar { c -> c.uppercase() }?.let { m -> "$m." } ?: "The relayer couldn't send test funds.") +
                                        " You can also get SOL at faucet.solana.com and USDC at faucet.circle.com (Solana devnet)."
                                },
                            )
                            refresh++
                        }
                    }
                },
                onReveal = setSecure,
                onPay = { withdraw = null; screen = Screen.Pay },
                onWithdraw = { r -> charge = null; withdraw = r; screen = Screen.Pay },
                onAgent = { screen = Screen.Agent },
                onShield = { screen = Screen.Shield },
                onFinish = {
                    finishing = true
                    finishError = null
                    scope.launch {
                        finishError = shielder.finish(address.orEmpty())
                        finishing = false
                        refresh++
                    }
                },
                onMoveToFast = {
                    val note = largestNote ?: 0L
                    payKind = PayKind.Move
                    payProgress = null
                    payResult = null
                    screen = Screen.Paying
                    scope.launch {
                        payResult = runCatching {
                            val q = payer.quote()
                            val id = fast.ensure()
                            payer.pay(id.vault, note, q, recipientToken = id.tokens) { payProgress = it }
                        }.getOrElse { Payer.Result.Failed("The relayer isn't reachable. Your note is still in the pool.") }
                        record(Entry.Kind.Moved, payResult)
                    }
                },
                onTestProof = { screen = Screen.Proving },
                onRetry = { refresh++ },
                onTap = { tapError = null; screen = Screen.Tap },
                onCharge = { screen = Screen.Charge },
                onNextCurrency = {
                    val c = prices?.choices().orEmpty()
                    if (c.isNotEmpty()) {
                        currency = c[(c.indexOf(currency) + 1) % c.size]
                        prefs.edit { putString("currency", currency) }
                    }
                },
                onOpenTx = { ref ->
                    // "<sig>?mainnet" is a token payment; everything else is on devnet.
                    val url = if (ref.endsWith("?mainnet")) "https://explorer.solana.com/tx/${ref.removeSuffix("?mainnet")}"
                    else "https://explorer.solana.com/tx/$ref?cluster=devnet"
                    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                },
                onCopyAddress = {
                    (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                        .setPrimaryClip(ClipData.newPlainText("Solana address", address))
                    Toast.makeText(ctx, "Address copied", Toast.LENGTH_SHORT).show()
                },
                onDisconnect = {
                    // Forget the wallet too (Seeker Connect deauthorizes and
                    // clears its stored authorization), so the next Connect
                    // asks which wallet instead of reusing the last one.
                    scope.launch { wallet.disconnect() }
                    prefs.edit { remove("address") }
                    address = null
                    lamports = null
                    screen = Screen.Welcome
                },
            )
            Screen.Pay -> PayScreen(
                charge, prices, currency, fastMicro, privateMicro, largestNote, poolLive, quote, quoteError,
                token = tokenUi,
                onTokenRoute = {
                    val c = charge
                    val a = address
                    val usd = prices?.usdcMicro?.get("usd")
                    if (c != null && a != null && tokenUi.options == null) {
                        tokenUi = TokenRouteUi()
                        scope.launch {
                            tokenUi = if (usd == null) TokenRouteUi(error = "Prices aren't loaded yet; try again in a moment.")
                            else runCatching { tokenPay.options(a, c.usdc, usd / 1e6) }
                                .fold({ TokenRouteUi(options = it) }, { TokenRouteUi(error = "Your wallet couldn't be read on mainnet. Try again.") })
                        }
                    }
                },
                onPickToken = { o ->
                    val c = charge
                    val a = address
                    val usd = prices?.usdcMicro?.get("usd")
                    if (c != null && a != null && usd != null && !tokenUi.quoting) {
                        tokenUi = tokenUi.copy(picked = o, quote = null, quoting = true, quoteError = null)
                        scope.launch {
                            val r = runCatching { tokenPay.quote(a, c.to, o, c.usdc, usd / 1e6) }
                            tokenUi = tokenUi.copy(quote = r.getOrNull(), quoting = false, quoteError = r.exceptionOrNull()?.message)
                        }
                    }
                },
                pasteText = {
                    val t = (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                        .primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString()
                    // A pasted charge link is a charge, not an address.
                    val link = chargeLinkIn(t)
                    if (link != null) { host.tapped.value = link; null } else t
                },
                presetTo = if (withdraw != null) address else null,
                presetRoute = withdraw,
                onBack = { charge = null; withdraw = null; screen = Screen.Home },
                onPay = { route, to, micro ->
                    val toSelf = charge == null && to == address
                    val ref = charge?.ref
                    fun remember(r: Payer.Result?) {
                        if (ref != null && r is Payer.Result.Paid) {
                            prefs.edit { putStringSet("paid_refs", prefs.getStringSet("paid_refs", emptySet()).orEmpty() + ref) }
                        }
                    }
                    val q = quote
                    payProgress = null
                    payResult = null
                    val pick = tokenUi.picked
                    val usd = prices?.usdcMicro?.get("usd")
                    val c = charge
                    if (route == SendRoute.Token && pick != null && usd != null && c != null && address != null) {
                        payKind = PayKind.Token
                        screen = Screen.Paying
                        val a = address.orEmpty()
                        scope.launch {
                            // A fresh quote: the one on screen may be past its blockhash.
                            payResult = runCatching { tokenPay.quote(a, c.to, pick, c.usdc, usd / 1e6) }
                                .fold({ q -> tokenPay.pay(a, q, c.usdc) }, { Payer.Result.Failed(it.message ?: "The price check failed.") })
                            record(Entry.Kind.PaidToken, payResult, pick.symbol)
                            remember(payResult)
                        }
                    } else if (route == SendRoute.Fast) {
                        payKind = PayKind.Fast
                        screen = Screen.Paying
                        scope.launch {
                            payResult = fast.pay(to, micro)
                            if (toSelf) record(Entry.Kind.ToWallet, payResult, "fast") else record(Entry.Kind.PaidFast, payResult)
                            remember(payResult)
                        }
                    } else if (q != null) {
                        payKind = PayKind.Private
                        screen = Screen.Paying
                        scope.launch {
                            payResult = payer.pay(to, micro, q) { payProgress = it }
                            if (toSelf) record(Entry.Kind.ToWallet, payResult, "private") else record(Entry.Kind.PaidPrivate, payResult)
                            remember(payResult)
                        }
                    }
                },
            )
            Screen.Paying -> PayingScreen(payKind, payProgress, payResult, onDone = {
                if (payResult is Payer.Result.Paid) charge = null
                screen = if (payResult is Payer.Result.Failed && charge != null) Screen.Pay else Screen.Home
                payResult = null
                refresh++
            })
            Screen.Shield -> ShieldScreen(
                address.orEmpty(), listSize, shielder,
                onBack = { screen = Screen.Home },
                onShielded = { micro ->
                    val e = Entry(Entry.Kind.Shielded, micro, 0, "", System.currentTimeMillis())
                    scope.launch { withContext(Dispatchers.IO) { runCatching { log.add(e) } } }
                    refresh++
                    screen = Screen.Home
                },
            )
            Screen.Proving -> ProvingScreen(onDone = { screen = Screen.Home })
            Screen.Agent -> AgentScreen(
                fast, prices, currency,
                savedAgent = prefs.getString("agent", null),
                onSaveAgent = { a -> prefs.edit { putString("agent", a) } },
                pasteText = {
                    (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                        .primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString()
                },
                onOpenTx = { sig -> runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://explorer.solana.com/tx/$sig?cluster=devnet"))) } },
                onBack = { refresh++; screen = Screen.Home },
            )
            Screen.Tap -> TapScreen(
                host.nfcState(), tapError,
                onPasteLink = {
                    val t = (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                        .primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString()
                    val link = chargeLinkIn(t)
                    if (link != null) host.tapped.value = link else tapError = "The clipboard has no Vineland charge link."
                },
                onBack = { tapError = null; screen = Screen.Home },
            )
            Screen.Charge -> ChargeScreen(
                address.orEmpty(), prices, currency, host.nfcState(),
                onBack = { screen = Screen.Home; refresh++ },
                onPaid = { micro ->
                    val e = Entry(Entry.Kind.Received, micro, 0, "", System.currentTimeMillis())
                    scope.launch { withContext(Dispatchers.IO) { runCatching { log.add(e) } } }
                },
            )
        }
    }
}
