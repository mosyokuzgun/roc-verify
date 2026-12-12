// Roc rapor doğrulama — tamamen tarayıcıda çalışır, hiçbir veri gönderilmez.
"use strict";
const RocVerify = (() => {
  // Google donanım anahtar sertifikası kökleri (SubjectPublicKeyInfo, base64)
  const GOOGLE_ROOTS = [
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdSSxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggjnar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGqC4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQoVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+OJtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/EgsTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRiigHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+MRPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9EaDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5UmAGMCAwEAAQ==",
    "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEI9ojcU7fPlsFCjxy6IRqzgeOoK0b+YsV9FPQywiyw8EQRTkJ9u3qwfnI4DGoSLlBqClTXJfgfCcZvs60FikNMHnu4fkRzObfgDkU2KNXezT9/RQ+XvNslxPHrHCowhGr",
  ];
  // Roc'un resmi imza sertifikası özetleri (SHA-256). Play sürümünün özeti yayından sonra eklenecek.
  const ROC_PACKAGE = "com.roc.app";
  const ROC_SIGNERS = {
    "3f066e95cdd81f660fea133838fa67035d0124f0f0e88f7ec8a2771e87cd2a12": "Roc (doğrudan APK)",
  };

  // Zaman damgası servislerinin kökleri (DigiCert Trusted Root G4)
  const TSA_ROOTS = [
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAv+aQc2jeu+RdSjwwIjBpM+zCpyUuySE98orYWcLhKac9WKt2ms2uexuEDcQwH/MbpDgW61bGl20dq7J58soR0uRf1gU8Ug9SH8aeFaV+vp+pVxZZVXKvaJNwwrK6dZlqczKU0RBEEC7fgvMHhOZ0O21x4i0MG+4g1ckgHWMpLc7sXk7Ik/ghYZs06wXGXuxbGrzryc/NrDRAX7F6Zu53yEioZldXn1RYjgwrt0+nMNlW7sp7XeOtyU9e5TXnMcvak17cjo+A2raRmECQecN4x7axxLVqGDgDEI3Y1DekLgV9iPWCPhCRcKtVgkEy19sEcypukQF8IUzUvK4bA3VdeGbZOjFEmjNAvwjXWkmkwuapoGfdpCe8oU85tRFYF/ckXEaPZPfBaYh2mHY9WV1CdoeJl2l6SPDgohIbZpp0yt5LHucOY67m1O+SkjqePdwA5EUlibaaRBkrfsCUtNJhbesz2cXfSwQAzH0clcOP9yGyshG3u3/y1YxwLEFgqrFjGESVGnZifvaAsPvoZKYz0YkH4b235kOkGLimdwHhD5QMIR2yVCkliWzlDlJRR3S+Jqy2QXXeeqxfjT/JvNNBERJb5RBQ6zHFynIWIgnffEx1P2PsIV/EIFFrb7GrhotPwtZFX50g/KEexcCPorF+CiaZ9eRpL5gdLfXZqbId5RsCAwEAAQ==",
  ];

  const te = new TextEncoder(), td = new TextDecoder();
  const subtle = (globalThis.crypto || {}).subtle;

  function b64d(s) {
    s = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s); const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
  const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

  async function inflateRaw(u) {
    const ds = new DecompressionStream("deflate-raw");
    const out = new Response(new Blob([u]).stream().pipeThrough(ds));
    return new Uint8Array(await out.arrayBuffer());
  }

  // --- Basit DER okuyucu ---
  function node(buf, off) {
    const b = buf[off]; let p = off + 1; let num = b & 0x1f;
    if (num === 0x1f) { num = 0; let c; do { c = buf[p++]; num = num * 128 + (c & 0x7f); } while (c & 0x80); }
    let len = buf[p++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[p++]; }
    return { cls: b >> 6, cons: !!(b & 0x20), num, off, start: p, end: p + len, buf };
  }
  function kids(n) { const out = []; let p = n.start; while (p < n.end) { const c = node(n.buf, p); out.push(c); p = c.end; } return out; }
  const bytes = (n) => n.buf.slice(n.off, n.end);
  const content = (n) => n.buf.slice(n.start, n.end);
  function oid(n) {
    const u = content(n); const parts = [Math.floor(u[0] / 40), u[0] % 40]; let v = 0;
    for (let i = 1; i < u.length; i++) { v = v * 128 + (u[i] & 0x7f); if (!(u[i] & 0x80)) { parts.push(v); v = 0; } }
    return parts.join(".");
  }
  function int(n) { let v = 0; for (const b of content(n)) v = v * 256 + b; return v; }

  function parseCert(der) {
    const c = node(der, 0); const [tbs, alg, sig] = kids(c);
    const t = kids(tbs); let i = 0;
    if (t[0].cls === 2 && t[0].num === 0) i = 1;
    const spki = t[i + 5];
    const ext = t.find((x) => x.cls === 2 && x.num === 3);
    const exts = {};
    if (ext) for (const e of kids(kids(ext)[0])) { const k = kids(e); exts[oid(k[0])] = content(k[k.length - 1]); }
    const s = content(sig).slice(1); // BIT STRING: ilk bayt kullanılmayan bit sayısı
    return { tbs: bytes(tbs), sigAlg: oid(kids(alg)[0]), sig: s, spki: bytes(spki), exts };
  }

  function ecdsaRaw(derSig, size) {
    const s = node(derSig, 0); const [r, ss] = kids(s);
    const fix = (x) => { let u = content(x); while (u.length > size && u[0] === 0) u = u.slice(1); const o = new Uint8Array(size); o.set(u, size - u.length); return o; };
    const out = new Uint8Array(size * 2); out.set(fix(r)); out.set(fix(ss), size); return out;
  }

  async function importKey(spki, hash) {
    const k = kids(kids(node(spki, 0))[0]);
    const alg = oid(k[0]);
    if (alg === "1.2.840.10045.2.1") {
      const curve = oid(k[1]) === "1.3.132.0.34" ? "P-384" : "P-256";
      return { key: await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: curve }, false, ["verify"]), ec: curve === "P-384" ? 48 : 32 };
    }
    return { key: await subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]), ec: 0 };
  }

  async function verifySig(spki, sigAlg, sig, data) {
    const hash = { "1.2.840.10045.4.3.2": "SHA-256", "1.2.840.10045.4.3.3": "SHA-384", "1.2.840.10045.4.3.4": "SHA-512",
      "1.2.840.113549.1.1.11": "SHA-256", "1.2.840.113549.1.1.12": "SHA-384", "1.2.840.113549.1.1.13": "SHA-512" }[sigAlg];
    if (!hash) return false;
    const { key, ec } = await importKey(spki, hash);
    if (ec) return subtle.verify({ name: "ECDSA", hash }, key, ecdsaRaw(sig, ec), data);
    return subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sig, data);
  }

  // Anahtar açıklaması (1.3.6.1.4.1.11129.2.1.17)
  function keyDescription(ext) {
    const seq = kids(node(ext, 0));
    const level = ["Yazılım", "Güvenli donanım (TEE)", "StrongBox"][int(seq[1])] || "?";
    const out = { level, hw: int(seq[1]) > 0 };
    const tagged = (list, tag) => kids(list).find((x) => x.cls === 2 && x.num === tag);
    const sw = seq[6], hwl = seq[7];
    const app = tagged(sw, 709) || tagged(hwl, 709);
    if (app) {
      const inner = node(content(kids(app)[0]), 0); const [pkgs, digs] = kids(inner);
      out.packages = kids(pkgs).map((p) => td.decode(content(kids(p)[0])));
      out.digests = kids(digs).map((d) => hex(content(d)));
    }
    const rot = tagged(hwl, 704);
    if (rot) { const r = kids(kids(rot)[0]); out.locked = content(r[1])[0] !== 0; out.boot = ["Doğrulanmış", "Kendinden imzalı", "Doğrulanmamış", "Başarısız"][int(r[2])] || "?"; }
    return out;
  }

  async function checkChain(pubB64, chainB64) {
    const res = { ok: false, notes: [] };
    if (!chainB64.length) { res.notes.push("Anahtar sertifikası yok."); return res; }
    const certs = chainB64.map((c) => parseCert(b64d(c)));
    if (!eq(certs[0].spki, b64d(pubB64))) { res.notes.push("Sertifika, imzalayan anahtara ait değil."); return res; }
    for (let i = 0; i < certs.length; i++) {
      const issuer = certs[Math.min(i + 1, certs.length - 1)];
      if (!(await verifySig(issuer.spki, certs[i].sigAlg, certs[i].sig, certs[i].tbs))) { res.notes.push("Sertifika zinciri bozuk."); return res; }
    }
    const root = certs[certs.length - 1].spki;
    res.google = GOOGLE_ROOTS.some((r) => eq(b64d(r), root));
    const kd = certs.map((c) => c.exts["1.3.6.1.4.1.11129.2.1.17"]).find((x) => x);
    if (kd) Object.assign(res, keyDescription(kd));
    res.roc = (res.packages || []).includes(ROC_PACKAGE);
    res.signer = (res.digests || []).map((d) => ROC_SIGNERS[d]).find((x) => x);
    res.ok = res.google && res.hw && res.roc && !!res.signer;
    return res;
  }

  const HASH_OID = { "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512" };
  const RSA_BY_HASH = { "SHA-256": "1.2.840.113549.1.1.11", "SHA-384": "1.2.840.113549.1.1.12", "SHA-512": "1.2.840.113549.1.1.13" };
  const EC_BY_HASH = { "SHA-256": "1.2.840.10045.4.3.2", "SHA-384": "1.2.840.10045.4.3.3", "SHA-512": "1.2.840.10045.4.3.4" };

  /** RFC 3161 zaman damgası: imza, sertifika zinciri ve parmak izi kontrolü. */
  async function checkStamp(tokB64, expectHex, roots = TSA_ROOTS) {
    const tok = b64d(tokB64);
    const sd = kids(kids(node(tok, 0))[1])[0]; const sdk = kids(sd);
    const tst = content(kids(kids(sdk[2])[1])[0]);
    const tk = kids(node(tst, 0));
    const imprint = hex(content(kids(tk[2])[1]));
    const gt = td.decode(content(tk[4]));
    const time = new Date(Date.UTC(+gt.slice(0, 4), +gt.slice(4, 6) - 1, +gt.slice(6, 8), +gt.slice(8, 10), +gt.slice(10, 12), +gt.slice(12, 14)));
    const certNode = sdk.find((x) => x.cls === 2 && x.num === 0);
    const certs = certNode ? kids(certNode).map((c) => parseCert(bytes(c))) : [];
    const si = kids(kids(sdk[sdk.length - 1])[0]);
    const hash = HASH_OID[oid(kids(si[2])[0])];
    const sa = si.find((x) => x.cls === 2 && x.num === 0);
    const res = { time, match: imprint === expectHex, ok: false };
    if (!sa || !hash) return res;
    const attrs = bytes(sa); attrs[0] = 0x31; // imza SET olarak kodlanmış hali üzerinden
    const md = kids(sa).map((a) => kids(a)).find((a) => oid(a[0]) === "1.2.840.113549.1.9.4");
    const dig = new Uint8Array(await subtle.digest(hash, tst));
    if (!md || !eq(content(kids(md[1])[0]), dig)) return res;
    const sAlgOid = oid(kids(si[si.indexOf(sa) + 1])[0]);
    const sig = content(si[si.indexOf(sa) + 2]);
    const algFor = (spki) => sAlgOid === "1.2.840.113549.1.1.1" || sAlgOid.startsWith("1.2.840.113549")
      ? RSA_BY_HASH[hash] : sAlgOid === "1.2.840.10045.2.1" ? EC_BY_HASH[hash] : sAlgOid;
    let cur = null;
    for (const c of certs) if (await verifySig(c.spki, algFor(c.spki), sig, attrs).catch(() => false)) { cur = c; break; }
    if (!cur) return res;
    // Zinciri köke kadar takip et
    for (let step = 0; step < 5; step++) {
      for (const r of roots) if (await verifySig(b64d(r), cur.sigAlg, cur.sig, cur.tbs).catch(() => false)) { res.ok = res.match; return res; }
      let next = null;
      for (const c of certs) if (c !== cur && await verifySig(c.spki, cur.sigAlg, cur.sig, cur.tbs).catch(() => false)) { next = c; break; }
      if (!next) break; cur = next;
    }
    return res;
  }

  async function checkSig(raw, sigB64, pubB64) {
    try {
      const key = await subtle.importKey("spki", b64d(pubB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, ecdsaRaw(b64d(sigB64), 32), raw);
    } catch (e) { return false; }
  }

  async function keyId(pubB64) {
    const h = new Uint8Array(await subtle.digest("SHA-256", b64d(pubB64)));
    return hex(h.slice(0, 6)).match(/.{4}/g).join(" ");
  }

  /** "d.s.k" (adres # kısmı) */
  async function fromFragment(frag) {
    const [d, s, k] = frag.replace(/^#/, "").split(".");
    if (!d || !s || !k) throw new Error("Bağlantı eksik");
    const raw = await inflateRaw(b64d(d));
    return { text: td.decode(raw), sigOk: await checkSig(raw, s, k), keyId: await keyId(k), chain: null };
  }

  /** Ham veri dosyası ya da ham veri QR metni */
  async function fromText(t) {
    const get = (k) => (t.match(new RegExp("^" + k + "[:=]\\s*(\\S+)\\s*$", "m")) || [])[1];
    let raw;
    if (get("veri")) raw = b64d(get("veri"));
    else { // düz metin QR: imza satırından öncesi
      const i = t.lastIndexOf("\nimza="); if (i < 0) throw new Error("İmza bulunamadı");
      raw = te.encode(t.slice(0, i).replace(/\r/g, ""));
    }
    const sig = get("imza"), pub = get("anahtar");
    if (!sig || !pub) throw new Error("İmza ya da anahtar eksik");
    const chain = Array.from(t.matchAll(/^sertifika:\s*(\S+)\s*$/gm), (m) => m[1]);
    const text = td.decode(raw);
    const dl = (text.match(/^damga=([0-9a-f]{64})\|/m) || [])[1];
    const stamp = get("damga") && dl ? await checkStamp(get("damga"), dl).catch(() => ({ ok: false })) : null;
    return { text, stamp, sigOk: await checkSig(raw, sig, pub), keyId: await keyId(pub),
      chain: chain.length ? await checkChain(pub, chain).catch((e) => ({ ok: false, notes: ["Sertifika okunamadı: " + e.message] })) : null };
  }

  function parsePayload(text) {
    const out = { stops: [], moves: [], hidden: [], kv: {} };
    for (const line of text.split("\n")) {
      const i = line.indexOf("="); if (i < 0) continue;
      const k = line.slice(0, i), v = line.slice(i + 1), f = v.split("|");
      if (k === "yer") out.stops.push({ from: f[0], to: f[1], lat: f[2], lon: f[3], acc: f[4], n: f[5], name: f.slice(6).join("|") });
      else if (k === "yol") out.moves.push({ from: f[0], to: f[1], m: +f[2] });
      else if (k === "gizli") out.hidden.push({ from: f[0], to: f[1] });
      else if (k === "an") out.at = { at: f[0], before: f[1], after: f[2] };
      else if (k === "damga") out.damga = { hash: f[0], time: f[1], same: f[2] === "ayni" };
      else out.kv[k] = v;
    }
    return out;
  }

  return { fromFragment, fromText, parsePayload, checkChain, checkStamp, _test: { parseCert, keyDescription } };
})();
if (typeof module !== "undefined") module.exports = RocVerify;
