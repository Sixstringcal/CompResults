// Pure Web Crypto RFC 8291 (aes128gcm) + RFC 8292 (VAPID ES256) Web Push implementation
// Zero external dependencies; runs natively in Cloudflare Workers & Node 20+.

const textEncoder = new TextEncoder();

export function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str) {
  const clean = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(sig);
}

async function hkdfExtract(salt, ikm) {
  return hmacSha256(salt, ikm);
}

async function hkdfExpand(prk, info, length) {
  // Single-block expand (length <= 32 for all Web Push derivations)
  const blockInput = concatBytes(info, new Uint8Array([1]));
  const full = await hmacSha256(prk, blockInput);
  return full.slice(0, length);
}

export async function generateVapidKeyPair() {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  return {
    publicKey: base64UrlEncode(pubRaw),
    privateKey: privJwk.d,
  };
}

export async function buildVapidAuthHeader(endpoint, vapidPublicKey, vapidPrivateKey, subject = "mailto:alerts@calvinnielson.com") {
  const parsed = new URL(endpoint);
  const aud = `${parsed.protocol}//${parsed.host}`;
  const pubBytes = base64UrlDecode(vapidPublicKey);
  if (pubBytes.length !== 65 || pubBytes[0] !== 4) {
    throw new Error("Invalid VAPID public key (expected 65-byte uncompressed P-256 point)");
  }
  const x = base64UrlEncode(pubBytes.slice(1, 33));
  const y = base64UrlEncode(pubBytes.slice(33, 65));
  const privKey = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x,
      y,
      d: vapidPrivateKey,
      ext: true,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const headerB64 = base64UrlEncode(textEncoder.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const payloadB64 = base64UrlEncode(textEncoder.encode(JSON.stringify({ aud, exp, sub: subject })));
  const signingInput = textEncoder.encode(`${headerB64}.${payloadB64}`);
  const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privKey, signingInput);
  const jwt = `${headerB64}.${payloadB64}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
  return `vapid t=${jwt}, k=${vapidPublicKey}`;
}

export async function encryptWebPushPayload(plaintext, p256dhB64u, authB64u) {
  const uaPublic = base64UrlDecode(p256dhB64u);
  const authSecret = base64UrlDecode(authB4Safe(authB64u));
  if (uaPublic.length !== 65 || uaPublic[0] !== 4) {
    throw new Error("Invalid subscriber p256dh key");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid subscriber auth secret");
  }

  const uaKey = await crypto.subtle.importKey(
    "raw",
    uaPublic,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  const asKeyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", asKeyPair.publicKey));

  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: uaKey },
      asKeyPair.privateKey,
      256
    )
  );

  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);

  // RFC 8291 §3.3: IKM = HKDF-Expand(HKDF-Extract(auth_secret, ecdh_secret), "WebPush: info\0" || ua_public || as_public, 32)
  const prkKey = await hkdfExtract(authSecret, sharedSecret);
  const keyInfo = concatBytes(textEncoder.encode("WebPush: info\0"), uaPublic, asPublic);
  const ikm = await hkdfExpand(prkKey, keyInfo, 32);

  // RFC 8291 §3.4: CEK & NONCE
  const prk = await hkdfExtract(salt, ikm);
  const cek = await hkdfExpand(prk, textEncoder.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpand(prk, textEncoder.encode("Content-Encoding: nonce\0"), 12);

  const plainBytes = typeof plaintext === "string" ? textEncoder.encode(plaintext) : new Uint8Array(plaintext);
  const paddedPlain = concatBytes(plainBytes, new Uint8Array([2])); // RFC 8188 final record delimiter 0x02

  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, paddedPlain)
  );

  // 86-byte aes128gcm content-coding header: salt(16) || rs(4096 BE) || idlen(65) || asPublic(65)
  const rsBytes = new Uint8Array([0, 0, 16, 0]); // 4096
  const idLenByte = new Uint8Array([asPublic.length]);
  return concatBytes(salt, rsBytes, idLenByte, asPublic, ciphertext);
}

function authB4Safe(str) {
  return String(str || "").trim();
}

export async function sendWebPushNotification(fetchImpl, subscription, payloadObj, vapidConfig) {
  const endpoint = String(subscription?.endpoint || "").trim();
  const p256dh = String(subscription?.keys?.p256dh || "").trim();
  const auth = String(subscription?.keys?.auth || "").trim();
  if (!endpoint || !p256dh || !auth) {
    return { ok: false, status: 400, expired: false, error: "incomplete_subscription" };
  }
  const bodyBytes = await encryptWebPushPayload(JSON.stringify(payloadObj), p256dh, auth);
  const authHeader = await buildVapidAuthHeader(
    endpoint,
    vapidConfig.publicKey,
    vapidConfig.privateKey,
    vapidConfig.subject || "mailto:alerts@calvinnielson.com"
  );

  const res = await fetchImpl(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "aes128gcm",
      "TTL": "3600",
      "Urgency": "high",
      "Authorization": authHeader,
    },
    body: bodyBytes,
  });

  const status = res?.status || 0;
  const expired = status === 404 || status === 410;
  if (!res?.ok) {
    let errText = "";
    try {
      errText = await res.text();
    } catch {}
    return { ok: false, status, expired, error: errText.slice(0, 200) || `HTTP ${status}` };
  }
  return { ok: true, status, expired: false };
}
