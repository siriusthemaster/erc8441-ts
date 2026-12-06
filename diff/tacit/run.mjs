/* global fetch, Buffer, process, console */
// Differential leg: Tacit's ERC-8441 scheme 3 code (z0r0z/tacit, dapp/stealth-pq.js, merged in PR 235),
// pinned by commit, run over vectors/shared/erc8441-scheme3-shared-v1.json. Prints a JSON report.
// Tacit has no keygen from a 128-byte seed (its keys come from the wallet), so keygenReject is not run here.
//   node diff/tacit/run.mjs [vectors.json]
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const COMMIT = 'eae4dbe08db94759bccefc5b0392cec91d7ce76e';
const FILES = ['dapp/stealth-pq.js', 'dapp/stealth-withdraw.js', 'dapp/sha3.js', 'dapp/vendor/tacit-deps.min.js', 'dapp/vendor/tacit-pq.min.js'];
const here = dirname(fileURLToPath(import.meta.url));
const work = resolve(here, 'work', COMMIT);

const pinned = {};
for (const f of FILES) {
  const out = resolve(work, f);
  if (!existsSync(out)) {
    const r = await fetch(`https://raw.githubusercontent.com/z0r0z/tacit/${COMMIT}/${f}`);
    if (!r.ok) throw new Error(`fetch ${f}: ${r.status}`);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, Buffer.from(await r.arrayBuffer()));
  }
  pinned[f] = createHash('sha256').update(readFileSync(out)).digest('hex');
}
const t = await import(pathToFileURL(resolve(work, 'dapp/stealth-pq.js')).href);

const v = JSON.parse(readFileSync(process.argv[2] ?? resolve(here, '../../vectors/shared/erc8441-scheme3-shared-v1.json'), 'utf8'));
let checks = 0;
const mismatches = [];
const check = (id, field, ok, got) => { checks++; if (!ok) mismatches.push({ id, field, tacit: got }); };
const eq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const spendingPk = (meta) => '0x' + meta.slice(2, 68);

for (const p of v.payments) {
  let d;
  try { d = t.deriveStealthPq(p.metaAddress, { esk: p.esk, m: p.m }); } catch (e) { check(p.id, 'deriveStealthPq', false, String(e)); continue; }
  check(p.id, 'stealthAddress', eq(d.stealthAddress, p.stealthAddress), d.stealthAddress);
  check(p.id, 'ephemeralPubKey', eq(d.ephemeralPublicKey, p.ephemeralPubKey), d.ephemeralPublicKey.slice(0, 18));
  check(p.id, 'viewTag', Number(d.viewTag) === p.viewTag, d.viewTag);
  const sc = t.pqScanner(p.trackingKey, spendingPk(p.metaAddress));
  const m = t.openPq(sc, { stealthAddress: p.stealthAddress, ephemeralPublicKey: p.ephemeralPubKey, metadata: '0x' + p.viewTag.toString(16).padStart(2, '0') });
  if (!m) { check(p.id, 'scan', false, 'no match'); continue; }
  check(p.id, 'ss', eq(m.ss, p.ss), m.ss);
  check(p.id, 'stealthKey', eq(t.pqStealthKey(p.spendingKey, m.ss), p.stealthKey), 'redacted');
}

const byId = Object.fromEntries(v.payments.map((p) => [p.id, p]));
for (const c of v.scan) {
  const p = byId[c.payment];
  const sc = t.pqScanner(p.trackingKey, spendingPk(p.metaAddress));
  let got;
  try { got = t.openPq(sc, { stealthAddress: c.stealthAddress, ephemeralPublicKey: c.ephemeralPubKey, metadata: c.metadata }) ? 'match' : 'skip'; } catch (e) { got = `throw: ${e.message}`; }
  check(c.id, 'scan', got === c.expect, got);
}

for (const c of v.metaReject) {
  let got;
  try { t.parsePqMeta(c.metaAddress); got = 'accept'; } catch { got = 'reject'; }
  check(c.id, 'parsePqMeta', got === 'reject', got);
}

const notes = [];
for (const c of v.encapsulateReject) {
  let stage;
  try { t.parsePqMeta(c.metaAddress); try { t.deriveStealthPq(c.metaAddress, { esk: c.esk, m: c.m }); stage = 'accepted'; } catch { stage = 'error at encapsulation'; } } catch { stage = 'reject at parse'; }
  check(c.id, 'send', stage !== 'accepted', stage);
  notes.push({ id: c.id, stage });
}

console.log(JSON.stringify({ implementation: `z0r0z/tacit @${COMMIT} dapp/stealth-pq.js (PR 235)`, files: pinned, checks, skipped: ['keygenReject (no seed keygen in Tacit)'], mismatches, notes }, null, 2));
