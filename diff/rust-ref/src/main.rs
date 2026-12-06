//! Runs the ERC author's reference over the shared vectors and prints a JSON report.
//! usage: cargo run --release -- <vectors.json>
use pqsa_core::{ExportableSpendKey, StealthScheme};
use pqsa_per_payment::SchemeId3 as S;
use serde_json::{Value, json};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).expect("hex")
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("field {k}"))
}

fn main() {
    let path = std::env::args().nth(1).expect("vectors path");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut checks = 0u32;
    let mut notes: Vec<Value> = vec![];
    let mut mismatches: Vec<Value> = vec![];
    let mut check = |id: &str, field: &str, ok: bool, got: String| {
        checks += 1;
        if !ok {
            mismatches.push(json!({ "id": id, "field": field, "reference": got }));
        }
    };

    for p in v["payments"].as_array().unwrap() {
        let id = s(p, "id");
        let (meta, master, tracking) = match S::keygen(&unhex(s(p, "keygenSeed"))) {
            Ok(k) => k,
            Err(e) => {
                check(id, "keygen", false, format!("{e:?}"));
                continue;
            }
        };
        let meta_bytes = S::meta_to_bytes(&meta);
        check(id, "metaAddress", meta_bytes == unhex(s(p, "metaAddress")), hex::encode(&meta_bytes));
        let seed = [unhex(s(p, "esk")), unhex(s(p, "m"))].concat();
        let ann = match S::announce(&meta, &seed) {
            Ok(a) => a,
            Err(e) => {
                check(id, "announce", false, format!("{e:?}"));
                continue;
            }
        };
        let (addr, epk_ct, md) = S::announcement_to_bytes(&ann);
        check(id, "stealthAddress", addr.to_vec() == unhex(s(p, "stealthAddress")), hex::encode(addr));
        check(id, "ephemeralPubKey", epk_ct == unhex(s(p, "ephemeralPubKey")), hex::encode(&epk_ct[..8]));
        check(id, "viewTag", md == vec![p["viewTag"].as_u64().unwrap() as u8], hex::encode(&md));
        let scanner = S::bind(&tracking, &meta).expect("bind");
        match S::scan(&scanner, &ann) {
            None => check(id, "scan", false, "no match".into()),
            Some(m) => {
                check(id, "ss", m.shared_secret.to_vec() == unhex(s(p, "ss")), hex::encode(*m.shared_secret));
                let k = S::spend_key(&master, &m).expect("spend key");
                let kb = S::spend_key_bytes(&k).to_vec();
                check(id, "stealthKey", kb == unhex(s(p, "stealthKey")), "redacted".into());
            }
        }
    }

    // Scan cases: rebuild the payment's scanner, parse the announcement from wire bytes, scan.
    let pays: Vec<&Value> = v["payments"].as_array().unwrap().iter().collect();
    for c in v["scan"].as_array().unwrap() {
        let id = s(c, "id");
        let p = pays.iter().find(|p| s(p, "id") == s(c, "payment")).unwrap();
        let (meta, _, tracking) = S::keygen(&unhex(s(p, "keygenSeed"))).unwrap();
        let scanner = S::bind(&tracking, &meta).unwrap();
        let addr: [u8; 20] = unhex(s(c, "stealthAddress")).try_into().unwrap();
        let got = S::announcement_from_bytes(&addr, &unhex(s(c, "ephemeralPubKey")), &unhex(s(c, "metadata")))
            .and_then(|a| S::scan(&scanner, &a));
        let want_match = s(c, "expect") == "match";
        check(id, "scan", got.is_some() == want_match, if got.is_some() { "match".into() } else { "skip".into() });
    }

    for c in v["keygenReject"].as_array().unwrap() {
        let r = S::keygen(&unhex(s(c, "keygenSeed")));
        check(s(c, "id"), "keygen", r.is_err(), if r.is_err() { "reject".into() } else { "accept".into() });
    }
    for c in v["metaReject"].as_array().unwrap() {
        let r = S::meta_from_bytes(&unhex(s(c, "metaAddress")));
        check(s(c, "id"), "metaFromBytes", r.is_none(), if r.is_none() { "reject".into() } else { "accept".into() });
    }

    for c in v["encapsulateReject"].as_array().unwrap() {
        let seed = [unhex(s(c, "esk")), unhex(s(c, "m"))].concat();
        let parsed = S::meta_from_bytes(&unhex(s(c, "metaAddress")));
        let stage = match &parsed {
            None => "reject at parse",
            Some(meta) => if S::announce(meta, &seed).is_err() { "error at encapsulation" } else { "accepted" },
        };
        check(s(c, "id"), "send", stage != "accepted", stage.into());
        notes.push(json!({ "id": s(c, "id"), "stage": stage }));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "implementation": "namnc/pq-stealth-scheme3-public @9e053212d275b217c1a59b24ae7c21f05d7b39aa (crates/per-payment SchemeId3)",
            "checks": checks,
            "mismatches": mismatches,
            "notes": notes,
        }))
        .unwrap()
    );
}
