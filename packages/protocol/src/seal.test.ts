import { describe, expect, it } from "vitest";

import vector from "./fixtures/seal.json";
import { seal } from "./seal";

const CURVE = { name: "ECDH", namedCurve: "P-256" } as const;

const bytes = (text: string) => {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/");
  return Uint8Array.from(
    atob(padded + "=".repeat((4 - (padded.length % 4)) % 4)),
    (char) => char.charCodeAt(0),
  );
};

const text = (data: Uint8Array) =>
  btoa(String.fromCharCode(...data))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");

async function open(privateKey: CryptoKey, publicKey: string, sealed: string) {
  const body = JSON.parse(new TextDecoder().decode(bytes(sealed))) as {
    v: number;
    epk: string;
    iv: string;
    ct: string;
  };
  const epk = bytes(body.epk);
  const shared = await crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: await crypto.subtle.importKey("raw", epk, CURVE, false, []),
    },
    privateKey,
    256,
  );
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array([...epk, ...bytes(publicKey)]),
      info: new TextEncoder().encode("krynodes-seal-v1"),
    },
    await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]),
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  return {
    version: body.v,
    text: new TextDecoder().decode(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes(body.iv) },
        key,
        bytes(body.ct),
      ),
    ),
  };
}

const recipientKey = () => {
  const raw = bytes(vector.public);
  return crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      d: vector.private,
      x: text(raw.slice(1, 33)),
      y: text(raw.slice(33)),
    },
    CURVE,
    false,
    ["deriveBits"],
  );
};

describe("sealing for a server", () => {
  it("opens with the fixture's private key, and so does what the browser sealed first", async () => {
    const key = await recipientKey();
    expect(await open(key, vector.public, vector.envelope)).toEqual({
      version: 1,
      text: vector.plaintext,
    });
    const sealed = await seal(vector.public, vector.plaintext);
    expect(await open(key, vector.public, sealed)).toEqual({
      version: 1,
      text: vector.plaintext,
    });
    expect(await seal(vector.public, vector.plaintext)).not.toBe(sealed);
  });

  it("seals bytes the way it seals text", async () => {
    const key = await recipientKey();
    const sealed = await seal(
      vector.public,
      new TextEncoder().encode(vector.plaintext),
    );
    expect((await open(key, vector.public, sealed)).text).toBe(
      vector.plaintext,
    );
  });

  it("is opened by that key alone", async () => {
    const other = (await crypto.subtle.generateKey(CURVE, true, [
      "deriveBits",
    ])) as CryptoKeyPair;
    const sealed = await seal(vector.public, "TOKEN=one");
    await expect(
      open(other.privateKey, vector.public, sealed),
    ).rejects.toThrow();
  });

  it("refuses a key that is not a server key", async () => {
    await expect(seal("short", "x")).rejects.toThrow();
    await expect(seal("", "x")).rejects.toThrow();
  });
});
