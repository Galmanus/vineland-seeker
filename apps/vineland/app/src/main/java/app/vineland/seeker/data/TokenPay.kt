package app.vineland.seeker.data

import app.vineland.seeker.Native
import kotlinx.coroutines.delay
import java.security.SecureRandom
import java.util.Base64
import kotlin.math.pow
import kotlin.random.asKotlinRandom

/**
 * Plan 8: pay a charge with any token the wallet holds on mainnet. The shop
 * gets at least the charge in mainnet USDC; the wallet signs only after
 * CoinGecko's referee and a dry run on Solana both pass.
 */
class TokenPay(private val wallet: Wallet) {
    data class Option(val holding: Mainnet.Holding, val price: TokenPrice) {
        val symbol get() = price.symbol.ifEmpty { holding.mint.take(4) }

        /** What it can spend, in base units: SOL keeps its fees back. */
        val spendable get() = if (holding.mint == AnyToken.SOL_MINT) maxOf(0L, holding.raw - AnyToken.FEE_LAMPORTS) else holding.raw

        val usd get() = spendable / 10.0.pow(holding.decimals) * price.usd
    }

    private val rnd = SecureRandom().asKotlinRandom()

    /**
     * The wallet's mainnet tokens CoinGecko prices at more than the charge,
     * richest first. Collectibles and mainnet USDC itself are left out.
     */
    suspend fun options(owner: String, chargeMicro: Long, usdcUsd: Double): List<Option> {
        val held = Mainnet.holdings(owner).filter { !(it.decimals == 0 && it.raw == 1L) && it.mint != AnyToken.USDC_MAINNET }
        val popular = Relayer.tokensPopular()
        val ask = AnyToken.priceRequest(held.map { it.mint }, popular.keys.toList(), MAX_MINTS, rnd)
        val priced = popular + if (ask.isEmpty()) emptyMap() else Relayer.tokens(ask)
        val need = chargeMicro / 1e6 * usdcUsd * 1.05
        return held.mapNotNull { h -> priced[h.mint]?.let { Option(h, it) } }
            .filter { it.usd >= need && AnyToken.offerable(it.price) }.sortedByDescending { it.usd }
    }

    /**
     * A quote the wallet may sign: sized from CoinGecko's price, grown until
     * Jupiter guarantees the charge, judged by the referee, then dry-run.
     */
    suspend fun quote(owner: String, shop: String, o: Option, chargeMicro: Long, usdcUsd: Double): AnyToken.Quote {
        var input = AnyToken.inputFor(chargeMicro, o.price, usdcUsd, slack = 0.01)
        var q = Jupiter.order(o.holding.mint, input, owner, shop)
        for (i in 0 until 3) {
            if (q.minOut >= chargeMicro) break
            input = AnyToken.grow(input, q.minOut, chargeMicro)
            delay(2_100) // keyless Jupiter: one request every 2 s
            q = Jupiter.order(o.holding.mint, input, owner, shop)
        }
        if (q.inAmount > o.spendable) error("Not enough ${o.symbol} for this charge.")
        AnyToken.refuse(chargeMicro, o.price, usdcUsd, q, owner)?.let { error(it) }

        val isSol = o.holding.mint == AnyToken.SOL_MINT
        val shopUsdc = Native.address("ata", shop, AnyToken.USDC_MAINNET, 0)
        val watch = listOf(shopUsdc, owner) + if (isSol) emptyList() else listOf(o.holding.account)
        val before = Mainnet.balances(watch)
        val (err, after) = Mainnet.simulate(q.transaction, watch)
        if (err != null || after.size != watch.size) error("In a dry run on Solana the swap fails.")
        AnyToken.simulationRefuses(
            chargeMicro,
            merchantGain = after[0].second - before[0].second,
            inputSpent = if (isSol) 0L else before[2].second - after[2].second,
            solSpent = before[1].first - after[1].first,
            q = q, inputIsSol = isSol,
        )?.let { error(it) }
        return q
    }

    /** The wallet signs the dry-run transaction unchanged; Jupiter lands it. */
    suspend fun pay(owner: String, q: AnyToken.Quote, chargeMicro: Long): Payer.Result {
        val tx = Base64.getDecoder().decode(q.transaction)
        return when (val s = wallet.signMainnet(owner, tx)) {
            is Wallet.Signed.Failed -> Payer.Result.Failed(s.reason)
            is Wallet.Signed.Ok -> {
                if (!AnyToken.messageOf(s.tx).contentEquals(AnyToken.messageOf(tx))) {
                    Payer.Result.Failed("The wallet changed the transaction, so it wasn't sent.")
                } else {
                    runCatching { Jupiter.execute(Base64.getEncoder().encodeToString(s.tx), q.requestId) }
                        .fold({ Payer.Result.Paid(chargeMicro, chargeMicro, 0, it) }, { Payer.Result.Failed(it.message ?: "The swap didn't land.") })
                }
            }
        }
    }

    private companion object {
        const val MAX_MINTS = 30
    }
}
