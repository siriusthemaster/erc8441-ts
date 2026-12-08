//! stdio adapter: the conformance runner writes one JSON request per line, this answers one per line.
//! Wraps the ERC author's Rust reference (pqsa-per-payment SchemeId3) behind the four adapter methods.
use std::io::{BufRead, Write};

use pqsa_core::{Bytes32, ExportableSpendKey, StealthScheme};
use pqsa_kem::{Kem, MlKem768};
use pqsa_per_payment::{MetaAddress, SchemeId3 as S, Tracking, erc5564};
use serde_json::{Value, json};
use zeroize::Zeroizing;

type R = Result<Value, String>;

fn unhex(v: &Value) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or("expected a hex string")?;
    hex::decode(s.trim_start_matches("0x")).map_err(|e| e.to_string())
}
fn hx(b: &[u8]) -> Value {
    Value::String(format!("0x{}", hex::encode(b)))
}
fn e<E: std::fmt::Debug>(x: E) -> String {
    format!("{x:?}")
}

fn keygen(p: &[Value]) -> R {
    let (meta, master, tracking) = S::keygen(&unhex(&p[0])?).map_err(e)?;
    let viewing = tracking.viewing_ec_seed.as_ref().ok_or("no viewing seed")?;
    let tracking_bytes = [&viewing[..], &tracking.kem_seed[..]].concat();
    Ok(json!({ "metaAddress": hx(&S::meta_to_bytes(&meta)), "trackingKey": hx(&tracking_bytes), "spendingKey": hx(&master.spending_seed[..]) }))
}

fn send(p: &[Value]) -> R {
    let meta = S::meta_from_bytes(&unhex(&p[0])?).ok_or("meta-address does not decode")?;
    let seed = [unhex(&p[1]["esk"])?, unhex(&p[1]["m"])?].concat();
    let ann = S::announce(&meta, &seed).map_err(e)?;
    let (addr, epk_ct, md) = S::announcement_to_bytes(&ann);
    Ok(json!({ "stealthAddress": hx(&addr), "ephemeralPubKey": hx(&epk_ct), "viewTag": md[0] }))
}

fn scan(p: &[Value]) -> R {
    let vk = unhex(&p[0]["trackingKey"])?;
    if vk.len() != 96 {
        return Err("tracking key is not 96 bytes".into());
    }
    let viewing_seed: Bytes32 = vk[..32].try_into().unwrap();
    let spending = pqsa_ec::decode_point(&unhex(&p[0]["spendingPublicKey"])?).map_err(e)?;
    let viewing = pqsa_ec::public_point(&viewing_seed).map_err(e)?;
    let (ek, _) = MlKem768::keygen(&vk[32..]).map_err(e)?;
    let meta = MetaAddress::new(spending, viewing, ek).map_err(e)?;
    let tracking = Tracking { viewing_ec_seed: Some(Zeroizing::new(viewing_seed)), kem_seed: Zeroizing::new(vk[32..].to_vec()) };
    let scanner = S::bind(&tracking, &meta).map_err(e)?;
    let addr: [u8; 20] = unhex(&p[1]["stealthAddress"])?.try_into().map_err(|_| "stealthAddress is not 20 bytes")?;
    let found = S::announcement_from_bytes(&addr, &unhex(&p[1]["ephemeralPubKey"])?, &unhex(&p[1]["metadata"])?)
        .and_then(|a| S::scan(&scanner, &a))
        .is_some();
    Ok(Value::Bool(found))
}

fn stealth_key(p: &[Value]) -> R {
    let addr: [u8; 20] = unhex(&p[1]["stealthAddress"])?.try_into().map_err(|_| "stealthAddress is not 20 bytes")?;
    let k = erc5564::compute_stealth_key(&addr, &unhex(&p[1]["ephemeralPubKey"])?, &unhex(&p[0]["trackingKey"])?, &unhex(&p[0]["spendingKey"])?).map_err(e)?;
    Ok(hx(S::spend_key_bytes(&k)))
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(req) = serde_json::from_str::<Value>(&line) else { continue };
        let params = req["params"].as_array().cloned().unwrap_or_default();
        let res = match req["method"].as_str().unwrap_or("") {
            "keygen" => keygen(&params),
            "send" => send(&params),
            "scan" => scan(&params),
            "stealthKey" => stealth_key(&params),
            m => Err(format!("unknown method {m}")),
        };
        let msg = match res {
            Ok(v) => json!({ "id": req["id"], "result": v }),
            Err(err) => json!({ "id": req["id"], "error": err }),
        };
        writeln!(out, "{msg}").unwrap();
        out.flush().unwrap();
    }
}
