const encoder = new TextEncoder();
const INFO = encoder.encode("krynodes-seal-v1");
const CURVE = { name: "ECDH", namedCurve: "P-256" } as const;

function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

function fromB64url(text: string): Uint8Array<ArrayBuffer> {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function joinBytes(...parts: Uint8Array[]) {
  const joined = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0),
  );
  let at = 0;
  for (const part of parts) {
    joined.set(part, at);
    at += part.length;
  }
  return joined;
}

export async function cipherKey(
  secret: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  info: Uint8Array<ArrayBuffer>,
  usage: "encrypt" | "decrypt",
) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

export async function seal(
  publicKey: string,
  plaintext: string | Uint8Array<ArrayBuffer>,
): Promise<string> {
  const recipientRaw = fromB64url(publicKey);
  const recipient = await crypto.subtle.importKey(
    "raw",
    recipientRaw,
    CURVE,
    false,
    [],
  );
  const ephemeral = (await crypto.subtle.generateKey(CURVE, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: recipient },
    ephemeral.privateKey,
    256,
  );
  const epk = new Uint8Array(
    await crypto.subtle.exportKey("raw", ephemeral.publicKey),
  );
  const key = await cipherKey(
    new Uint8Array(shared),
    joinBytes(epk, recipientRaw),
    INFO,
    "encrypt",
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body =
    typeof plaintext === "string" ? encoder.encode(plaintext) : plaintext;
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, body);
  return b64url(
    encoder.encode(
      JSON.stringify({
        v: 1,
        epk: b64url(epk),
        iv: b64url(iv),
        ct: b64url(ct),
      }),
    ),
  );
}
