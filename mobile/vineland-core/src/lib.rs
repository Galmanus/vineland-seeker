//! # vineland-core
//!
//! What runs on the phone and nowhere else: note secrets and the proofs made
//! from them. Kotlin (`app.vineland.seeker.Native`) calls the functions below
//! over JNI; every export catches panics, so a bug here surfaces as an error
//! string in the app, never as an abort across the FFI boundary.
//!
//! Milestone 1 (plan 6): [`bench_prove`], the toolchain proof.
//! Milestone 3: [`shield_plan`], a fresh note and the transactions that
//! put it in the pool.

pub mod charge;
pub mod fast;
pub mod pay;
pub mod screening;
pub mod shield;
pub mod solana;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use riverrun_m31::value::{prove_transfer, verify_transfer, TransferWitness};
use riverrun_m31::{prove_membership_crowd_for, verify_membership_crowd_for, zk::Seed, PathStep, CROWD_DEPTH};

const NUM_QUERIES: usize = 12;
const LOG_BLOWUP: usize = 7;

/// Prove one transfer + its membership `runs` times at production parameters
/// (the two proofs a Private payment sends to the relayer), verify both, and
/// report one JSON line per run. Same witness as mirror-pool
/// `examples/bench_value_mobile.rs`, so the numbers compare directly.
pub fn bench_prove(runs: u32) -> String {
    let secret = [11, 22, 33, 44, 55, 66, 77, 88];
    let action = [101, 202, 303, 404, 505, 606];
    let binding = [7u8; 32];
    let blinder = [9, 8, 7, 6, 5, 4, 3, 2];
    let path: [PathStep; CROWD_DEPTH] = core::array::from_fn(|i| PathStep {
        sibling: core::array::from_fn(|j| ((i * 31 + j * 7 + 1) as u64) % ((1 << 31) - 1)),
        node_on_right: i % 3 == 0,
    });
    let w = TransferWitness {
        secret,
        value: 100_000_000,
        round: [3, 0, 0, 0, 0, 0, 0, 0],
        blinder,
        pay: ([1, 2, 3, 4, 5, 6, 7, 8], 25_000_000),
        change: ([8, 7, 6, 5, 4, 3, 2, 1], 70_000_000),
        v_pub: 5_000_000,
        min_pay: 10_000_000,
    };
    let mut out = Vec::new();
    for run in 0..runs.max(1) as u64 {
        let t0 = Instant::now();
        let Some((tp, public, leaf)) = prove_transfer(&w, action, &binding, NUM_QUERIES, LOG_BLOWUP, Seed::reproducible(run + 1)) else {
            return r#"{"error":"witness does not conserve"}"#.to_string();
        };
        let t1 = Instant::now();
        let (mp, c, root) = prove_membership_crowd_for(&binding, leaf, blinder, &path, NUM_QUERIES, LOG_BLOWUP, Seed::reproducible(run + 100));
        let t2 = Instant::now();
        let ok = verify_transfer(&tp, &public, &binding, NUM_QUERIES, LOG_BLOWUP)
            && verify_membership_crowd_for(&binding, &mp, c, root, NUM_QUERIES, LOG_BLOWUP);
        let t3 = Instant::now();
        out.push(format!(
            r#"{{"run":{run},"transfer_ms":{},"membership_ms":{},"total_ms":{},"verify_ms":{},"verified":{ok},"transfer_bytes":{},"membership_bytes":{}}}"#,
            (t1 - t0).as_millis(),
            (t2 - t1).as_millis(),
            (t2 - t0).as_millis(),
            (t3 - t2).as_millis(),
            tp.to_postcard().len(),
            mp.to_postcard().len()
        ));
    }
    format!("[{}]", out.join(","))
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|j| j.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_benchProve(mut env: JNIEnv, _class: JClass, runs: jint) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| bench_prove(runs.max(1) as u32)))
        .unwrap_or_else(|_| r#"{"error":"panic in vineland-core"}"#.to_string());
    to_jstring(&mut env, &result)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fresh note of `value` base units and its shield. The secret comes from
/// the OS RNG and leaves only in the returned text, which the app seals in
/// the Keystore before it asks the wallet to sign. Lines: `ok`, secret,
/// inner, leaf (hex), index, then one unsigned transaction per line (hex);
/// or `err` and a sentence.
#[allow(clippy::too_many_arguments)]
pub fn shield_plan(program: &str, pool: &str, pool_data: &[u8], tree_data: &[u8], screening_data: &[u8], depositor: &str, value: u64, blockhash: &str, list: &str) -> String {
    let run = || -> Result<String, String> {
        let set = screening::SanctionsSet::from_list(list)?;
        let accounts = shield::Accounts {
            program: solana::key(program)?,
            pool: solana::key(pool)?,
            pool_data: pool_data.to_vec(),
            tree_data: tree_data.to_vec(),
            screening_data: screening_data.to_vec(),
        };
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| format!("no randomness: {e}"))?;
        let secret = shield::secret_from(&seed);
        let p = shield::plan(&accounts, &set, &solana::key(depositor)?, secret, value, &solana::key(blockhash)?)?;
        let mut out = format!("ok\n{}\n{}\n{}\n{}\n", hex(&shield::digest_bytes(&p.secret)), hex(&p.inner), hex(&p.leaf), p.index);
        for tx in &p.txs {
            out += &hex(tx);
            out.push('\n');
        }
        Ok(out)
    };
    run().unwrap_or_else(|e| format!("err\n{e}\n"))
}

fn bytes_of(env: &mut JNIEnv, a: &JByteArray) -> Vec<u8> {
    env.convert_byte_array(a).unwrap_or_default()
}

fn string_of(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_vineland_seeker_Native_shieldPlan<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    program: JString<'l>,
    pool: JString<'l>,
    pool_data: JByteArray<'l>,
    tree_data: JByteArray<'l>,
    screening_data: JByteArray<'l>,
    depositor: JString<'l>,
    value: jlong,
    blockhash: JString<'l>,
    list: JString<'l>,
) -> jstring {
    let args = (
        string_of(&mut env, &program),
        string_of(&mut env, &pool),
        bytes_of(&mut env, &pool_data),
        bytes_of(&mut env, &tree_data),
        bytes_of(&mut env, &screening_data),
        string_of(&mut env, &depositor),
        string_of(&mut env, &blockhash),
        string_of(&mut env, &list),
    );
    let result = catch_unwind(AssertUnwindSafe(|| {
        if value <= 0 {
            return "err\namount must be positive\n".to_string();
        }
        shield_plan(&args.0, &args.1, &args.2, &args.3, &args.4, &args.5, value as u64, &args.6, &args.7)
    }))
    .unwrap_or_else(|_| "err\npanic in vineland-core\n".to_string());
    to_jstring(&mut env, &result)
}

/// Unsigned `insert` transactions (hex, one per line after `ok`) that fold
/// every leaf the pool has, or `err` and a sentence.
pub fn fold_plan(program: &str, pool: &str, pool_data: &[u8], tree_data: &[u8], payer: &str, blockhash: &str) -> String {
    let run = || -> Result<String, String> {
        let txs = shield::fold(&solana::key(program)?, &solana::key(pool)?, pool_data, tree_data, &solana::key(payer)?, &solana::key(blockhash)?)?;
        Ok(txs.iter().fold("ok\n".to_string(), |mut out, tx| {
            out += &hex(tx);
            out.push('\n');
            out
        }))
    };
    run().unwrap_or_else(|e| format!("err\n{e}\n"))
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_foldPlan<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    program: JString<'l>,
    pool: JString<'l>,
    pool_data: JByteArray<'l>,
    tree_data: JByteArray<'l>,
    payer: JString<'l>,
    blockhash: JString<'l>,
) -> jstring {
    let args = (
        string_of(&mut env, &program),
        string_of(&mut env, &pool),
        bytes_of(&mut env, &pool_data),
        bytes_of(&mut env, &tree_data),
        string_of(&mut env, &payer),
        string_of(&mut env, &blockhash),
    );
    let result = catch_unwind(AssertUnwindSafe(|| fold_plan(&args.0, &args.1, &args.2, &args.3, &args.4, &args.5)))
        .unwrap_or_else(|_| "err\npanic in vineland-core\n".to_string());
    to_jstring(&mut env, &result)
}

fn random_limbs() -> Result<[u64; 8], String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    Ok(shield::secret_from(&b))
}

fn limbs_hex(h: &str) -> Result<[u64; 8], String> {
    let b: Vec<u8> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2).unwrap_or("zz"), 16)).collect::<Result<_, _>>().map_err(|_| "bad note secret")?;
    let b: [u8; 32] = b.try_into().map_err(|_| "bad note secret")?;
    Ok(shield::digest_limbs(&b))
}

/// Prove a Private payment (an exit of `v_pub` to `recipient`'s token
/// account). `leaves` is every leaf of the pool, 32 bytes each, by index.
/// Lines: `ok`, change secret, change value, change leaf, nullifier, the
/// nullifier's record address, anonymity set size, then the relayer's JSON
/// body on one line; or `err` and a sentence.
#[allow(clippy::too_many_arguments)]
pub fn pay_prove(
    program: &str,
    pool: &str,
    pool_data: &[u8],
    tree_data: &[u8],
    leaves: &[u8],
    secret_hex: &str,
    value: u64,
    index: u32,
    recipient: &str,
    recipient_token: &str,
    relayer_token: &str,
    relayer_fee: u64,
    v_pub: u64,
) -> String {
    let run = || -> Result<String, String> {
        let program = solana::key(program)?;
        let pool_key = solana::key(pool)?;
        let mint = shield::parse_pool(pool_data).ok_or("could not read the pool")?.mint;
        let leaves: Vec<[u8; 32]> = leaves.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let fresh = pay::Fresh {
            pay_secret: random_limbs()?,
            change_secret: random_limbs()?,
            blinder: random_limbs()?,
            seeds: {
                let mut s = [[0u8; 32]; 2];
                getrandom::getrandom(&mut s[0]).map_err(|e| e.to_string())?;
                getrandom::getrandom(&mut s[1]).map_err(|e| e.to_string())?;
                s
            },
        };
        let owner = solana::key(recipient)?;
        let note = pay::Spend { secret: limbs_hex(secret_hex)?, value, index };
        // Into the owner's ATA, or into the given token account (Move to Fast).
        let dest = if recipient_token.trim().is_empty() { shield::ata(&owner, &mint) } else { solana::key(recipient_token)? };
        let p = pay::prove_exit(&pool_key, pool_data, tree_data, &leaves, &note, &dest, &solana::key(relayer_token)?, relayer_fee, v_pub, &fresh)?;
        let spent = solana::find_pda(&[b"nullifier", &pool_key, &p.nullifier], &program).0;
        let body = if recipient_token.trim().is_empty() { p.json(recipient) } else { p.json_into(recipient, recipient_token) };
        Ok(format!(
            "ok\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            hex(&shield::digest_bytes(&p.change_secret)), p.change_value, hex(&p.out_change), hex(&p.nullifier), solana::b58(&spent), p.set_size, body
        ))
    };
    run().unwrap_or_else(|e| format!("err\n{e}\n"))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_vineland_seeker_Native_payProve<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    program: JString<'l>,
    pool: JString<'l>,
    pool_data: JByteArray<'l>,
    tree_data: JByteArray<'l>,
    leaves: JByteArray<'l>,
    secret: JString<'l>,
    value: jlong,
    index: jint,
    recipient: JString<'l>,
    recipient_token: JString<'l>,
    relayer_token: JString<'l>,
    relayer_fee: jlong,
    v_pub: jlong,
) -> jstring {
    let s = (
        string_of(&mut env, &program),
        string_of(&mut env, &pool),
        bytes_of(&mut env, &pool_data),
        bytes_of(&mut env, &tree_data),
        bytes_of(&mut env, &leaves),
        string_of(&mut env, &secret),
        string_of(&mut env, &recipient),
        string_of(&mut env, &relayer_token),
        string_of(&mut env, &recipient_token),
    );
    let result = catch_unwind(AssertUnwindSafe(|| {
        if value <= 0 || index < 0 || relayer_fee < 0 || v_pub <= 0 {
            return "err\nbad amounts\n".to_string();
        }
        pay_prove(&s.0, &s.1, &s.2, &s.3, &s.4, &s.5, value as u64, index as u32, &s.6, &s.8, &s.7, relayer_fee as u64, v_pub as u64)
    }))
    .unwrap_or_else(|_| "err\npanic in vineland-core\n".to_string());
    to_jstring(&mut env, &result)
}

/// `kind` "ata": the associated token account of (a = owner, b = mint).
/// `kind` "leaf": the LeafRecord of (a = program, b = pool, index).
/// Empty string on bad input.
pub fn address(kind: &str, a: &str, b: &str, index: u32) -> String {
    let (Ok(a), Ok(b)) = (solana::key(a), solana::key(b)) else { return String::new() };
    match kind {
        "ata" => solana::b58(&shield::ata(&a, &b)),
        "leaf" => solana::b58(&solana::find_pda(&[b"leaf", &b, &index.to_le_bytes()], &a).0),
        _ => String::new(),
    }
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_address<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    kind: JString<'l>,
    a: JString<'l>,
    b: JString<'l>,
    index: jint,
) -> jstring {
    let args = (string_of(&mut env, &kind), string_of(&mut env, &a), string_of(&mut env, &b));
    let result = catch_unwind(AssertUnwindSafe(|| address(&args.0, &args.1, &args.2, index.max(0) as u32))).unwrap_or_default();
    to_jstring(&mut env, &result)
}

/// A merchant's charge URI for `fiat_cents` of `cur` at `rate_micro` (that
/// currency per USDC × 1e6): `ok\n<uri>\n<usdc>` or `err\n<sentence>`.
pub fn charge_make(to: &str, fiat_cents: u64, cur: &str, rate_micro: u64, ref_hex: &str, name: &str) -> String {
    let made = (|| -> Result<(String, u64), String> {
        let usdc = charge::usdc_for(fiat_cents, rate_micro);
        let probe = format!(
            "{}v=1&to={to}&fiat={}.{:02}&cur={cur}&usdc={usdc}&ref={ref_hex}&name=x",
            charge::SCHEME,
            fiat_cents / 100,
            fiat_cents % 100
        );
        let mut c = charge::parse(&probe)?;
        c.name = name.chars().take(charge::NAME_MAX).collect();
        Ok((charge::format(&c), usdc))
    })();
    match made {
        Ok((uri, usdc)) => format!("ok\n{uri}\n{usdc}"),
        Err(e) => format!("err\n{e}"),
    }
}

/// `ok\n<to>\n<fiat_cents>\n<cur>\n<usdc>\n<ref hex>\n<name>` or `err\n<sentence>`.
pub fn charge_parse(uri: &str) -> String {
    match charge::parse(uri) {
        Ok(c) => format!(
            "ok\n{}\n{}\n{}\n{}\n{}\n{}",
            solana::b58(&c.to),
            c.fiat_cents,
            c.cur,
            c.usdc,
            c.refid.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            c.name
        ),
        Err(e) => format!("err\n{e}"),
    }
}

/// The customer's check: `ok\n<usdc>\n<ok|warn>` or `err\n<sentence>`.
pub fn charge_check(uri: &str, rate_micro: u64, usd_micro: u64, age_s: u64) -> String {
    match charge::parse(uri).and_then(|c| charge::check(&c, rate_micro, usd_micro, age_s)) {
        Ok((usdc, peg)) => format!("ok\n{usdc}\n{}", if peg == charge::Peg::Warn { "warn" } else { "ok" }),
        Err(e) => format!("err\n{e}"),
    }
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_chargeMake<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    to: JString<'l>,
    fiat_cents: jlong,
    cur: JString<'l>,
    rate_micro: jlong,
    ref_hex: JString<'l>,
    name: JString<'l>,
) -> jstring {
    let a = (string_of(&mut env, &to), string_of(&mut env, &cur), string_of(&mut env, &ref_hex), string_of(&mut env, &name));
    let r = catch_unwind(AssertUnwindSafe(|| charge_make(&a.0, fiat_cents.max(0) as u64, &a.1, rate_micro.max(0) as u64, &a.2, &a.3)))
        .unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_chargeParse<'l>(mut env: JNIEnv<'l>, _class: JClass<'l>, uri: JString<'l>) -> jstring {
    let u = string_of(&mut env, &uri);
    let r = catch_unwind(AssertUnwindSafe(|| charge_parse(&u))).unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_chargeCheck<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    uri: JString<'l>,
    rate_micro: jlong,
    usd_micro: jlong,
    age_s: jlong,
) -> jstring {
    let u = string_of(&mut env, &uri);
    let r = catch_unwind(AssertUnwindSafe(|| charge_check(&u, rate_micro.max(0) as u64, usd_micro.max(0) as u64, age_s.max(0) as u64)))
        .unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    let v = hex_bytes(s)?;
    v.try_into().map_err(|_| "expected 32 bytes".to_string())
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string())).collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A new Fast identity: `<sk hex>\n<pk hex>\n<vault_id hex>\n<salt hex>`.
pub fn fast_keygen() -> String {
    let (sk, pk) = fast::keygen();
    let mut id = [0u8; 64];
    getrandom::getrandom(&mut id).expect("OS randomness");
    format!("{}\n{}\n{}\n{}", to_hex(&sk), to_hex(&pk), to_hex(&id[..32]), to_hex(&id[32..]))
}

/// `ok\n<pk_hash hex>\n<auth hex>\n<vault b58>\n<tokens b58>\n<fkey b58>` or `err\n..`.
pub fn fast_ids(program: &str, pk_hex: &str, vault_id_hex: &str, salt_hex: &str) -> String {
    let r = (|| -> Result<String, String> {
        let program = solana::key(program)?;
        let pk = hex_bytes(pk_hex)?;
        let pkh = fast::pk_hash(&pk);
        let vault = fast::vault_pda(&program, &hex32(vault_id_hex)?);
        Ok(format!(
            "ok\n{}\n{}\n{}\n{}\n{}",
            to_hex(&pkh),
            to_hex(&fast::auth(&hex32(salt_hex)?, &pkh)),
            solana::b58(&vault),
            solana::b58(&fast::tokens_pda(&program, &vault)),
            solana::b58(&fast::key_pda(&program, &pkh))
        ))
    })();
    r.unwrap_or_else(|e| format!("err\n{e}"))
}

/// Falcon signature (hex) over an agent's rules (vineland-pq GRANT_SESSION):
/// `providers` is comma-separated base58 owners. `err\n..` on bad input.
#[allow(clippy::too_many_arguments)]
pub fn fast_grant_sign(sk_hex: &str, program: &str, vault: &str, nonce: u64, agent: &str, cap: u64, window: i64, expiry: i64, providers: &str) -> String {
    let r = (|| -> Result<String, String> {
        let shops = providers.split(',').filter(|p| !p.trim().is_empty()).map(solana::key).collect::<Result<Vec<_>, _>>()?;
        if shops.is_empty() || shops.len() > 4 || cap == 0 || window <= 0 {
            return Err("an allowance needs 1 to 4 shops, a cap and a window".into());
        }
        let m = fast::grant_message(&solana::key(program)?, &solana::key(vault)?, nonce, &solana::key(agent)?, cap, window, expiry, &shops);
        Ok(to_hex(&fast::sign(&hex_bytes(sk_hex)?, &m)?))
    })();
    r.unwrap_or_else(|e| format!("err\n{e}"))
}

/// Falcon signature (hex) revoking [agent]'s session on [vault].
pub fn fast_revoke_sign(sk_hex: &str, program: &str, vault: &str, nonce: u64, agent: &str) -> String {
    let r = (|| -> Result<String, String> {
        let (program, vault) = (solana::key(program)?, solana::key(vault)?);
        let session = fast::session_pda(&program, &vault, &solana::key(agent)?);
        Ok(to_hex(&fast::sign(&hex_bytes(sk_hex)?, &fast::revoke_message(&program, &vault, nonce, &session))?))
    })();
    r.unwrap_or_else(|e| format!("err\n{e}"))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_vineland_seeker_Native_fastGrantSign<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    sk: JString<'l>,
    program: JString<'l>,
    vault: JString<'l>,
    nonce: jlong,
    agent: JString<'l>,
    cap: jlong,
    window: jlong,
    expiry: jlong,
    providers: JString<'l>,
) -> jstring {
    let a = (string_of(&mut env, &sk), string_of(&mut env, &program), string_of(&mut env, &vault), string_of(&mut env, &agent), string_of(&mut env, &providers));
    let r = catch_unwind(AssertUnwindSafe(|| fast_grant_sign(&a.0, &a.1, &a.2, nonce.max(0) as u64, &a.3, cap.max(0) as u64, window, expiry, &a.4)))
        .unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_fastRevokeSign<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    sk: JString<'l>,
    program: JString<'l>,
    vault: JString<'l>,
    nonce: jlong,
    agent: JString<'l>,
) -> jstring {
    let a = (string_of(&mut env, &sk), string_of(&mut env, &program), string_of(&mut env, &vault), string_of(&mut env, &agent));
    let r = catch_unwind(AssertUnwindSafe(|| fast_revoke_sign(&a.0, &a.1, &a.2, nonce.max(0) as u64, &a.3))).unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

/// Falcon signature (hex) over the vault's spend message, or `err\n..`.
pub fn fast_sign(sk_hex: &str, program: &str, vault: &str, nonce: u64, dest: &str, amount: u64) -> String {
    let r = (|| -> Result<String, String> {
        let m = fast::spend_message(&solana::key(program)?, &solana::key(vault)?, nonce, &solana::key(dest)?, amount);
        Ok(to_hex(&fast::sign(&hex_bytes(sk_hex)?, &m)?))
    })();
    r.unwrap_or_else(|e| format!("err\n{e}"))
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_fastKeygen<'l>(mut env: JNIEnv<'l>, _class: JClass<'l>) -> jstring {
    let r = catch_unwind(fast_keygen).unwrap_or_default();
    to_jstring(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_fastIds<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    program: JString<'l>,
    pk: JString<'l>,
    vault_id: JString<'l>,
    salt: JString<'l>,
) -> jstring {
    let a = (string_of(&mut env, &program), string_of(&mut env, &pk), string_of(&mut env, &vault_id), string_of(&mut env, &salt));
    let r = catch_unwind(AssertUnwindSafe(|| fast_ids(&a.0, &a.1, &a.2, &a.3))).unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_fastSign<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    sk: JString<'l>,
    program: JString<'l>,
    vault: JString<'l>,
    nonce: jlong,
    dest: JString<'l>,
    amount: jlong,
) -> jstring {
    let a = (string_of(&mut env, &sk), string_of(&mut env, &program), string_of(&mut env, &vault), string_of(&mut env, &dest));
    let r = catch_unwind(AssertUnwindSafe(|| fast_sign(&a.0, &a.1, &a.2, nonce.max(0) as u64, &a.3, amount.max(0) as u64)))
        .unwrap_or_else(|_| "err\ninternal error".into());
    to_jstring(&mut env, &r)
}

/// The smallest note that can still be paid out (see `pay::min_note`); 0 when
/// the pool account can't be read.
#[no_mangle]
pub extern "system" fn Java_app_vineland_seeker_Native_minNote<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    pool_data: jni::objects::JByteArray<'l>,
    relayer_fee: jni::sys::jlong,
) -> jni::sys::jlong {
    let data = env.convert_byte_array(&pool_data).unwrap_or_default();
    catch_unwind(AssertUnwindSafe(|| pay::min_note(&data, relayer_fee.max(0) as u64).unwrap_or(0))).unwrap_or(0) as jni::sys::jlong
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_charge_without_a_name_round_trips() {
        let m = super::charge_make("7oCJMtC8D5hhWYo8q1aAm3YUsJQyRJAEnTjzcPLh5McQ", 5000, "brl", 5_680_000, "0102030405060708", "");
        let l: Vec<&str> = m.lines().collect();
        assert_eq!(l[0], "ok", "{m}");
        let p = super::charge_parse(l[1]);
        assert!(p.starts_with("ok\n"), "{p}");
        assert!(super::charge_check(l[1], 5_680_000, 999_957, 30).starts_with("ok\n"));
    }

    #[test]
    fn a_made_charge_parses_and_checks() {
        let m = super::charge_make("7oCJMtC8D5hhWYo8q1aAm3YUsJQyRJAEnTjzcPLh5McQ", 5000, "brl", 5_400_000, "0102030405060708", "Ana");
        let l: Vec<&str> = m.lines().collect();
        assert_eq!((l[0], l[2]), ("ok", "9259260"), "{m}");
        assert!(super::charge_parse(l[1]).starts_with("ok\n7oCJ"));
        assert_eq!(super::charge_check(l[1], 5_400_000, 1_000_000, 10), "ok\n9259260\nok");
        assert!(super::charge_make("bad", 5000, "brl", 5_400_000, "0102030405060708", "Ana").starts_with("err\n"));
    }

    #[test]
    fn a_fast_identity_signs_what_its_key_verifies() {
        let k = super::fast_keygen();
        let l: Vec<&str> = k.lines().collect();
        assert_eq!(l.len(), 4);
        let program = "J8ySexME2JFyLUdtou3sLBvTks6rc2RRA3UZRB9RHvp6";
        let ids = super::fast_ids(program, l[1], l[2], l[3]);
        let ids: Vec<&str> = ids.lines().collect();
        assert_eq!(ids[0], "ok");
        let dest = "7oCJMtC8D5hhWYo8q1aAm3YUsJQyRJAEnTjzcPLh5McQ";
        let sig = super::fast_sign(l[0], program, ids[3], 4, dest, 1_000_000);
        let m = crate::fast::spend_message(&crate::solana::key(program).unwrap(), &crate::solana::key(ids[3]).unwrap(), 4, &crate::solana::key(dest).unwrap(), 1_000_000);
        assert!(crate::fast::verify(&super::hex_bytes(l[1]).unwrap(), &m, &super::hex_bytes(&sig).unwrap()));
    }

    #[test]
    fn one_bench_run_verifies() {
        let s = super::bench_prove(1);
        assert!(s.contains(r#""verified":true"#), "{s}");
    }

    /// Against the devnet product pool's real accounts (saved to
    /// VINELAND_DEVNET_DIR by name) and the list the app bundles.
    #[test]
    #[ignore = "needs VINELAND_DEVNET_DIR with the pool, tree and screening accounts"]
    fn shield_plan_against_devnet_accounts() {
        let dir = std::env::var("VINELAND_DEVNET_DIR").unwrap();
        let read = |k: &str| std::fs::read(format!("{dir}/{k}")).unwrap();
        let pool = "e6Kro6XE9WKzYyEZoT73prD4nkUnQwoNTvGH7H3gTyb";
        let list = include_str!("../../../docs/sanctions/devnet-demo-list.txt");
        let s = super::shield_plan(
            "Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE",
            pool,
            &read(pool),
            &read("5fXByYrGqMxd3nT3riSDSQ8J6t9mr5Dn4Qe8VWmCoyM9"),
            &read("J29bWqNuaCdZ8eKAnCJSvpWveYnejDE4wkBQV4zexdve"),
            "7oCJMtC8D5hhWYo8q1aAm3YUsJQyRJAEnTjzcPLh5McQ",
            10_000_000,
            "11111111111111111111111111111111",
            list,
        );
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines[0], "ok", "{s}");
        println!("index {} txs {}", lines[4], lines.len() - 5);
    }

    /// Addresses the app reads, against what the cluster tools printed.
    #[test]
    fn addresses_match_the_cluster() {
        assert_eq!(
            super::address("ata", "BhdwyxJSN6oK78Q5tAtfdRFxtWWNr5VqyaVJUpdRibov", "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU", 0),
            "5uNgXxRrYVWFXYaWHqHALJ9oufcV7CudjooVEGtTxcDa"
        );
        assert_eq!(super::address("leaf", "x", "y", 0), "");
    }

    /// Bad input comes back as an `err` line, never a panic across JNI.
    #[test]
    fn shield_plan_reports_errors_as_text() {
        let s = super::shield_plan("x", "y", &[], &[], &[], "z", 1, "w", "");
        assert!(s.starts_with("err\n"), "{s}");
        let p = "Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE";
        let s = super::shield_plan(p, p, &[], &[], &[], p, 1, p, "");
        assert_eq!(s, "err\ncould not read the pool\n");
    }
}
