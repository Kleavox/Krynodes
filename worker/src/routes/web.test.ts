import { webArgsValid } from "@krynodes/protocol";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type { Env } from "../env";
import { toB64url } from "../lib/b64url";
import { accessKeys, ACCESS_TEAM, signAccessToken } from "../test/access-token";
import {
  ACCOUNT,
  cloudflareFake,
  DASHBOARD_AUD,
  ZONE,
} from "../test/cloudflare";
import { addNode, ORIGIN, testEnv } from "../test/env";
import { settle } from "../web/addresses";
import { Cloudflare } from "../web/cloudflare";

const HOST = "blog-server-1.example.test";
const CURVE = { name: "ECDH", namedCurve: "P-256" } as const;

const bytes = (text: string) => {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/");
  return Uint8Array.from(
    atob(padded + "=".repeat((4 - (padded.length % 4)) % 4)),
    (char) => char.charCodeAt(0),
  );
};

async function open(privateKey: CryptoKey, publicKey: string, sealed: string) {
  const body = JSON.parse(new TextDecoder().decode(bytes(sealed))) as {
    epk: string;
    iv: string;
    ct: string;
  };
  const epk = bytes(body.epk);
  const shared = await crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: await crypto.subtle.importKey("raw", epk, CURVE, false, []),
    } as unknown as SubtleCryptoDeriveKeyAlgorithm,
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
  return new TextDecoder().decode(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes(body.iv) },
      key,
      bytes(body.ct),
    ),
  );
}

let jwt = "";
let certs: JsonWebKey;
let node: { privateKey: CryptoKey; publicKey: string };

beforeAll(async () => {
  const keys = await accessKeys();
  certs = keys.jwk;
  const now = Date.now();
  jwt = await signAccessToken(keys.privateKey, {
    aud: [DASHBOARD_AUD],
    iss: `https://${ACCESS_TEAM}`,
    email: "operator@example.test",
    exp: now / 1000 + 3600,
  });
  const pair = (await crypto.subtle.generateKey(CURVE, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  node = {
    privateKey: pair.privateKey,
    publicKey: toB64url(
      new Uint8Array(
        (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer,
      ),
    ),
  };
});

afterEach(() => vi.unstubAllGlobals());

const INVENTORY = JSON.stringify({
  stacks: [
    {
      project: "blog",
      own: true,
      services: [{ service: "web", container: "blog-web-1" }],
    },
    {
      project: "shop",
      own: true,
      services: [{ service: "web", container: "shop-web-1" }],
    },
    {
      project: "foreign",
      own: false,
      services: [{ service: "web", container: "foreign-web-1" }],
    },
  ],
  removed: [],
});

async function setup(overrides: Partial<Env> = {}) {
  const fake = cloudflareFake();
  const fetcher = async (input: RequestInfo | URL, init?: RequestInit) =>
    String(input instanceof Request ? input.url : input).includes(
      "/cdn-cgi/access/certs",
    )
      ? Response.json({ keys: [certs] })
      : fake.fetch(input, init);
  vi.stubGlobal("fetch", fetcher);
  const harness = testEnv({
    CF_API_TOKEN: fake.token,
    CF_ZONE: "Example.Test ",
    ACCESS_TEAM_DOMAIN: ACCESS_TEAM,
    ACCESS_AUD: DASHBOARD_AUD,
    ...overrides,
  });
  const { db } = harness;
  await addNode(db, "n1", "server-1");
  await db
    .prepare("UPDATE nodes SET seal_key = ? WHERE id = 'n1'")
    .bind(node.publicKey)
    .run();
  await db
    .prepare(
      "INSERT INTO node_inventory (node_id, hash, body, updated_at) VALUES ('n1', 'h', ?, '2026-11-28T00:00:00.000Z')",
    )
    .bind(INVENTORY)
    .run();
  const send = (method: string, path: string, body?: unknown) =>
    harness.call(path, {
      method,
      headers: {
        origin: overrides.PUBLIC_ORIGIN ?? ORIGIN,
        "content-type": "application/json",
        "cf-access-jwt-assertion": jwt,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { ...harness, fake, fetcher, send };
}

const prepare = (extra: Record<string, unknown> = {}) => ({
  nodeId: "n1",
  project: "blog",
  service: "web",
  port: 8080,
  mode: "allow",
  name: "blog",
  emails: "Owner@Example.test, friend@example.test",
  ...extra,
});

const everyone = { mode: "everyone", emails: undefined };

async function refusal(response: Response) {
  return { status: response.status, ...((await response.json()) as object) };
}

describe("GET /api/web", () => {
  it("reports the setup and the addresses", async () => {
    const { send, db } = await setup();
    await db
      .prepare(
        "INSERT INTO settings (key, value) VALUES ('cloudflare_token_expires', '2027-10-05T00:00:00Z')",
      )
      .run();
    await db
      .prepare(
        "INSERT INTO web_addresses (hostname, node_id, project, service, port, mode, state, created_at, updated_at) VALUES (?, 'n1', 'blog', 'web', 8080, 'allow', 'open', 'x', 'x')",
      )
      .bind(HOST)
      .run();
    const response = await send("GET", "/api/web");
    expect(await response.json()).toEqual({
      setUp: true,
      zone: "example.test",
      allow: true,
      expiresOn: "2027-10-05T00:00:00Z",
      addresses: [
        {
          hostname: HOST,
          nodeId: "n1",
          project: "blog",
          service: "web",
          port: 8080,
          mode: "allow",
          state: "open",
          message: null,
        },
      ],
    });
  });

  it("reads the token's date from Cloudflare once for each token", async () => {
    const { send, db, fake } = await setup();
    const verifies = () =>
      fake.calls.filter((made) => made.path.endsWith("/tokens/verify")).length;
    expect(await (await send("GET", "/api/web")).json()).toMatchObject({
      expiresOn: "2027-10-05T00:00:00Z",
    });
    expect(verifies()).toBe(1);
    fake.expiresOn = "2027-12-01T00:00:00Z";
    await send("GET", "/api/web");
    expect(verifies()).toBe(1);
    await db
      .prepare(
        "UPDATE settings SET value = 'other' WHERE key = 'cloudflare_token_key'",
      )
      .run();
    expect(await (await send("GET", "/api/web")).json()).toMatchObject({
      expiresOn: "2027-12-01T00:00:00Z",
    });
    expect(verifies()).toBe(2);
  });

  it("still answers when Cloudflare cannot tell the date", async () => {
    const { send, fake } = await setup();
    fake.token = "another";
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const response = await send("GET", "/api/web");
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      setUp: true,
      expiresOn: null,
    });
  });

  it("is not set up without a token and has no allow without Access", async () => {
    const { call } = await setup({
      CF_API_TOKEN: undefined,
      ACCESS_TEAM_DOMAIN: undefined,
      ACCESS_AUD: undefined,
    });
    expect(await (await call("/api/web")).json()).toMatchObject({
      setUp: false,
      allow: false,
      expiresOn: null,
      addresses: [],
    });
  });
});

describe("POST /api/web/addresses", () => {
  it("refuses before the token is set", async () => {
    const { send, fake } = await setup({ CF_ZONE: undefined });
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toEqual({
      status: 409,
      code: "NOT_SET_UP",
      message: "Set the Cloudflare token first.",
    });
    expect(fake.calls).toEqual([]);
  });

  it("refuses a server without a seal key and a laptop", async () => {
    const { send, db } = await setup();
    await db.prepare("UPDATE nodes SET seal_key = NULL").run();
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toMatchObject({
      status: 400,
      message: "server-1 cannot open web addresses yet.",
    });
    await db.prepare("UPDATE nodes SET seal_key = 'k', kind = 'laptop'").run();
    expect((await send("POST", "/api/web/addresses", prepare())).status).toBe(
      400,
    );
    expect(
      (await send("POST", "/api/web/addresses", prepare({ nodeId: "n9" })))
        .status,
    ).toBe(404);
  });

  it("refuses a stack Krynodes does not run and an unknown service", async () => {
    const { send, fake } = await setup();
    expect(
      await refusal(
        await send(
          "POST",
          "/api/web/addresses",
          prepare({ project: "foreign" }),
        ),
      ),
    ).toMatchObject({
      status: 400,
      message: "server-1 has no stack named foreign that Krynodes runs.",
    });
    expect(
      await refusal(
        await send("POST", "/api/web/addresses", prepare({ service: "db" })),
      ),
    ).toMatchObject({
      status: 400,
      message: "blog on server-1 has no service named db.",
    });
    expect(fake.calls).toEqual([]);
  });

  it("refuses a name that makes no hostname or the dashboard's or agent's host", async () => {
    const bad = await setup();
    for (const name of ["-blog", "a_b", "x".repeat(63)]) {
      expect(
        (await bad.send("POST", "/api/web/addresses", prepare({ name })))
          .status,
      ).toBe(400);
    }
    for (const origin of [
      { PUBLIC_ORIGIN: "https://kry-server-1.example.test" },
      { AGENT_ORIGIN: "https://kry-server-1.example.test" },
    ]) {
      const { send, fake } = await setup(origin);
      const response = await send(
        "POST",
        "/api/web/addresses",
        prepare({ name: "kry" }),
      );
      expect(await refusal(response)).toEqual({
        status: 400,
        code: "REFUSED",
        message: "kry cannot be a web address on server-1; pick another name.",
      });
      expect(fake.calls).toEqual([]);
    }
  });

  it("refuses a hostname another stack uses", async () => {
    const { send, db, fake } = await setup();
    await db
      .prepare(
        "INSERT INTO web_addresses (hostname, node_id, project, state, created_at, updated_at) VALUES (?, 'n1', 'shop', 'open', 'x', 'x')",
      )
      .bind(HOST)
      .run();
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toEqual({
      status: 409,
      code: "NAME_TAKEN",
      message: `${HOST} is used by shop on server-1.`,
    });
    expect(fake.calls).toEqual([]);
  });

  it("refuses a name someone else has in DNS and leaves the record", async () => {
    const { send, fake } = await setup();
    const record = {
      id: "theirs",
      type: "A",
      name: HOST,
      content: "203.0.113.7",
      proxied: false,
    };
    fake.records.set(record.id, record);
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toEqual({
      status: 409,
      code: "TAKEN",
      message: `${HOST} already exists in DNS; pick another name.`,
    });
    expect(fake.records.get("theirs")).toEqual(record);
    expect(fake.calls.filter((call) => call.method !== "GET")).toEqual([]);
    expect(fake.apps.size).toBe(1);
  });

  it("for allow makes one Access app before it answers and holds no plain secret", async () => {
    const { send, db, fake } = await setup();
    const logged: unknown[] = [];
    for (const level of ["log", "warn", "error", "info"] as const) {
      vi.spyOn(console, level).mockImplementation((...parts) => {
        logged.push(parts);
      });
    }
    const response = await send("POST", "/api/web/addresses", prepare());
    expect(response.status).toBe(200);
    const text = await response.text();
    const { hostname, args } = JSON.parse(text) as {
      hostname: string;
      args: Record<string, string>;
    };
    expect(hostname).toBe(HOST);
    expect(webArgsValid("open", args)).toBe(true);
    const apps = [...fake.apps.values()].filter(
      (one) => one.name === `krynodes ${HOST}`,
    );
    expect(apps).toHaveLength(1);
    expect(args).toMatchObject({
      project: "blog",
      service: "web",
      port: "8080",
      account: ACCOUNT,
      mode: "allow",
      team: "example",
      aud: apps[0]!.aud,
      emails: "owner@example.test,friend@example.test",
    });
    const [tunnel] = [...fake.tunnels.values()];
    expect(tunnel).toMatchObject({ id: args.tunnel, name: "krynodes-n1" });
    expect(text).not.toContain(tunnel!.secret);
    const opened = JSON.parse(
      await open(node.privateKey, node.publicKey, args.credentials!),
    ) as Record<string, string>;
    expect(opened).toEqual({
      AccountTag: ACCOUNT,
      TunnelID: args.tunnel,
      TunnelSecret: tunnel!.secret,
    });
    const token = JSON.stringify({
      a: ACCOUNT,
      t: args.tunnel,
      s: tunnel!.secret,
    });
    for (const table of ["tunnels", "web_addresses", "actions", "settings"]) {
      const { results } = await db.prepare(`SELECT * FROM ${table}`).all();
      const dumped = JSON.stringify(results);
      expect(dumped).not.toContain(tunnel!.secret);
      expect(dumped).not.toContain(btoa(token));
    }
    expect(JSON.stringify(logged)).not.toContain(tunnel!.secret);
    expect(
      await db
        .prepare(
          "SELECT state, mode, pending FROM web_addresses WHERE hostname = ?",
        )
        .bind(HOST)
        .first(),
    ).toEqual({
      state: "opening",
      mode: null,
      pending: JSON.stringify({ service: "web", port: 8080, mode: "allow" }),
    });
    expect(
      await db.prepare("SELECT tunnel_id, account FROM tunnels").all(),
    ).toMatchObject({
      results: [{ tunnel_id: args.tunnel, account: ACCOUNT }],
    });
  });

  it("for everyone makes no Access app and asks for no emails", async () => {
    const { send, fake } = await setup();
    const response = await send(
      "POST",
      "/api/web/addresses",
      prepare(everyone),
    );
    const { args } = (await response.json()) as {
      args: Record<string, string>;
    };
    expect(webArgsValid("open", args)).toBe(true);
    expect(args.mode).toBe("everyone");
    expect(args).not.toHaveProperty("aud");
    expect(fake.apps.size).toBe(1);
    expect(
      (await send("POST", "/api/web/addresses", prepare({ mode: "everyone" })))
        .status,
    ).toBe(400);
    expect(
      (await send("POST", "/api/web/addresses", prepare({ emails: undefined })))
        .status,
    ).toBe(400);
    expect(
      (await send("POST", "/api/web/addresses", prepare({ path: "/" }))).status,
    ).toBe(400);
  });

  it("refuses allow when the dashboard is not behind Access", async () => {
    const { call, fake } = await setup({
      ACCESS_TEAM_DOMAIN: undefined,
      ACCESS_AUD: undefined,
    });
    const response = await call("/api/web/addresses", {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify(prepare()),
    });
    expect(response.status).toBe(409);
    expect(fake.calls).toEqual([]);
  });

  it("reuses the tunnel row and keeps the row's state on a second save", async () => {
    const { send, db, fake } = await setup();
    await send("POST", "/api/web/addresses", prepare());
    await db
      .prepare(
        "UPDATE web_addresses SET state = 'open', mode = 'allow', pending = NULL",
      )
      .run();
    const response = await send(
      "POST",
      "/api/web/addresses",
      prepare(everyone),
    );
    expect(response.status).toBe(200);
    expect(fake.tunnels.size).toBe(1);
    expect(
      await db
        .prepare("SELECT state, mode, pending FROM web_addresses")
        .first(),
    ).toEqual({
      state: "open",
      mode: "allow",
      pending: JSON.stringify({ service: "web", port: 8080, mode: "everyone" }),
    });
  });

  it("a lost race deletes the tunnel it made", async () => {
    const { send, db, fake, fetcher } = await setup();
    const theirs = await new Cloudflare(fake.token).tunnel(
      ACCOUNT,
      "krynodes-other",
    );
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const response = await fetcher(input, init);
        if (init?.method === "POST" && String(input).endsWith("/cfd_tunnel")) {
          await db
            .prepare(
              "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n1', ?, ?, 'x')",
            )
            .bind(theirs, ACCOUNT)
            .run();
        }
        return response;
      },
    );
    const response = await send(
      "POST",
      "/api/web/addresses",
      prepare(everyone),
    );
    const { args } = (await response.json()) as { args: { tunnel: string } };
    expect(args.tunnel).toBe(theirs);
    const made = [...fake.tunnels.values()].find(
      (one) => one.name === "krynodes-n1",
    );
    expect(made?.deleted).toBe(true);
  });

  it("a last close between an open's credentials and its row never wedges the server", async () => {
    const { send, db, env, fake, fetcher } = await setup();
    const first = await send("POST", "/api/web/addresses", prepare(everyone));
    const { args: before } = (await first.json()) as {
      args: { tunnel: string };
    };
    await db
      .prepare(
        "UPDATE web_addresses SET state = 'open', mode = 'everyone', service = 'web', port = 8080, pending = NULL",
      )
      .run();
    let closed = false;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const response = await fetcher(input, init);
        const url = String(input instanceof Request ? input.url : input);
        if (!closed && url.endsWith("/token")) {
          closed = true;
          await settle(env, "n1", "close", HOST, true, "Closed", "a1");
        }
        return response;
      },
    );
    const raced = await send(
      "POST",
      "/api/web/addresses",
      prepare({ ...everyone, project: "shop", name: "shop" }),
    );
    expect(raced.status).toBe(200);
    expect(fake.tunnels.get(before.tunnel)!.deleted).toBe(true);
    expect(
      await db.prepare("SELECT tunnel_id FROM tunnels").first(),
    ).toBeNull();
    const again = await send(
      "POST",
      "/api/web/addresses",
      prepare({ ...everyone, project: "shop", name: "shop" }),
    );
    expect(again.status).toBe(200);
    const { args: after } = (await again.json()) as {
      args: { tunnel: string };
    };
    expect(after.tunnel).not.toBe(before.tunnel);
    expect(fake.tunnels.get(after.tunnel)!.deleted).toBe(false);
    expect(await db.prepare("SELECT tunnel_id FROM tunnels").first()).toEqual({
      tunnel_id: after.tunnel,
    });
  });

  it("a stored tunnel Cloudflare no longer has is made again", async () => {
    for (const gone of ["deleted", "missing"]) {
      const { send, db, fake } = await setup();
      const stale = await new Cloudflare(fake.token).tunnel(
        ACCOUNT,
        "krynodes-n1",
      );
      await db
        .prepare(
          "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n1', ?, ?, 'x')",
        )
        .bind(stale, ACCOUNT)
        .run();
      if (gone === "deleted") fake.tunnels.get(stale)!.deleted = true;
      else fake.tunnels.delete(stale);
      const response = await send(
        "POST",
        "/api/web/addresses",
        prepare(everyone),
      );
      expect(response.status).toBe(200);
      const { args } = (await response.json()) as { args: { tunnel: string } };
      expect(args.tunnel).not.toBe(stale);
      expect(await db.prepare("SELECT tunnel_id FROM tunnels").first()).toEqual(
        { tunnel_id: args.tunnel },
      );
    }
  });

  it("refuses an open whose server was renamed while it was prepared", async () => {
    for (const mode of ["everyone", "allow"]) {
      const { send, db, fake, fetcher } = await setup();
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const response = await fetcher(input, init);
          const url = String(input instanceof Request ? input.url : input);
          if (url.endsWith("/token")) {
            await db
              .prepare("UPDATE nodes SET name = 'server-9' WHERE id = 'n1'")
              .run();
          }
          return response;
        },
      );
      expect(
        await refusal(
          await send(
            "POST",
            "/api/web/addresses",
            prepare(mode === "allow" ? {} : everyone),
          ),
        ),
      ).toEqual({
        status: 409,
        code: "RENAMED",
        message: "server-1 was renamed; open the address again.",
      });
      expect(
        await db.prepare("SELECT hostname FROM web_addresses").first(),
      ).toBeNull();
      expect(
        [...fake.apps.values()].some((one) => one.name === `krynodes ${HOST}`),
      ).toBe(false);
    }
  });

  it("a save that loses the name after its login was made removes the login", async () => {
    for (const winner of ["everyone", "allow"]) {
      const { send, db, fake, fetcher } = await setup();
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const response = await fetcher(input, init);
          if (
            init?.method === "POST" &&
            String(input).endsWith("/access/apps")
          ) {
            await db
              .prepare(
                "INSERT INTO web_addresses (hostname, node_id, project, mode, state, created_at, updated_at) VALUES (?, 'n1', 'shop', ?, 'open', 'x', 'x')",
              )
              .bind(HOST, winner)
              .run();
          }
          return response;
        },
      );
      expect(
        await refusal(await send("POST", "/api/web/addresses", prepare())),
      ).toEqual({
        status: 409,
        code: "NAME_TAKEN",
        message: `${HOST} is used by shop on server-1.`,
      });
      expect(
        [...fake.apps.values()].some((one) => one.name === `krynodes ${HOST}`),
      ).toBe(winner === "allow");
    }
  });

  it("refuses settings the server would refuse before any login is made", async () => {
    const { send, db, fake } = await setup();
    fake.tunnels.set("tunnel-x", {
      id: "tunnel-x",
      name: "krynodes-n1",
      config_src: "local",
      secret: btoa("s".repeat(32)),
      connections: 0,
      deleted: false,
    });
    await db
      .prepare(
        "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n1', 'tunnel-x', ?, 'x')",
      )
      .bind(ACCOUNT)
      .run();
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toEqual({
      status: 400,
      code: "REFUSED",
      message: `server-1 would refuse the settings for ${HOST}.`,
    });
    expect(fake.apps.size).toBe(1);
    expect(fake.calls.some((call) => call.path.includes("/access/"))).toBe(
      false,
    );
  });

  it("answers 502 with Cloudflare's reason", async () => {
    const { send, fake } = await setup();
    fake.refuse(`GET /accounts/${ACCOUNT}/access/apps`, 500, "Internal error");
    expect(
      await refusal(await send("POST", "/api/web/addresses", prepare())),
    ).toEqual({
      status: 502,
      code: "CLOUDFLARE",
      message: "Cloudflare refused: Internal error.",
    });
  });
});

const signed = (command: Record<string, unknown>) =>
  JSON.stringify({
    grant: {
      grant: "e30",
      credentialId: "cGsx",
      authenticatorData: "AAAA",
      clientDataJSON: "e30",
      signature: "c2ln",
    },
    command: toB64url(new TextEncoder().encode(JSON.stringify(command))),
    signature: "c2ln",
  });

const webAction = (
  action: string,
  args: Record<string, string> | undefined,
  name = HOST,
  id = `web-${action}`,
) => ({
  nodeId: "n1",
  id,
  kind: "web",
  name,
  action,
  title: `${action} ${name}`,
  signed: signed({
    v: 1,
    id,
    nodeId: "n1",
    kind: "web",
    name,
    action,
    issuedAt: "2026-11-28T00:00:00.000Z",
    expiresAt: "2026-11-28T01:00:00.000Z",
    ...(args ? { args } : {}),
  }),
});

describe("web actions", () => {
  async function prepared() {
    const harness = await setup();
    harness.hub.online.push("n1");
    const response = await harness.send(
      "POST",
      "/api/web/addresses",
      prepare(),
    );
    const { args } = (await response.json()) as {
      args: Record<string, string>;
    };
    return { ...harness, args };
  }

  it("sends an open that matches the saved settings", async () => {
    const { send, args } = await prepared();
    expect(
      (await send("POST", "/api/actions", webAction("open", args))).status,
    ).toBe(201);
  });

  it("refuses args that fail the protocol, a path, or another mode", async () => {
    const { send, args } = await prepared();
    for (const bad of [
      { ...args, port: "0" },
      { ...args, path: "/admin" },
      { ...args, mode: "everyone" },
      undefined,
    ]) {
      const response = await send(
        "POST",
        "/api/actions",
        webAction("open", bad),
      );
      expect(response.status).toBe(400);
    }
    const { aud: _aud, team: _team, emails: _emails, ...open } = args;
    expect(
      await refusal(
        await send(
          "POST",
          "/api/actions",
          webAction("open", { ...open, mode: "everyone" }),
        ),
      ),
    ).toMatchObject({
      status: 400,
      message: `The signed command does not match the saved settings for ${HOST}.`,
    });
    expect(
      (await send("POST", "/api/actions", webAction("close", { path: "/" })))
        .status,
    ).toBe(400);
  });

  it("refuses a name with no row for that server", async () => {
    const { send, args } = await prepared();
    const other = "shop-server-1.example.test";
    expect(
      await refusal(
        await send(
          "POST",
          "/api/actions",
          webAction("close", undefined, other),
        ),
      ),
    ).toMatchObject({
      status: 400,
      message: `server-1 has no web address ${other}.`,
    });
    expect(
      (await send("POST", "/api/actions", webAction("open", args, other)))
        .status,
    ).toBe(400);
  });

  it("refuses an open with no pending settings", async () => {
    const { send, db, args } = await prepared();
    await db.prepare("UPDATE web_addresses SET pending = NULL").run();
    expect(
      await refusal(
        await send("POST", "/api/actions", webAction("open", args)),
      ),
    ).toMatchObject({
      status: 400,
      message: `Save ${HOST} again before opening it.`,
    });
    expect(
      (await send("POST", "/api/actions", webAction("close", undefined)))
        .status,
    ).toBe(201);
  });

  it("refuses a signed team that is not the dashboard's", async () => {
    const { send, args } = await prepared();
    expect(
      await refusal(
        await send(
          "POST",
          "/api/actions",
          webAction("open", { ...args, team: "other" }),
        ),
      ),
    ).toMatchObject({
      status: 400,
      message: `The signed command does not match the saved settings for ${HOST}.`,
    });
  });

  const loginOf = (fake: ReturnType<typeof cloudflareFake>) =>
    [...fake.apps.values()].some((one) => one.name === `krynodes ${HOST}`);
  const columns = (db: D1Database) =>
    db
      .prepare(
        "SELECT service, port, mode, state, message FROM web_addresses WHERE hostname = ?",
      )
      .bind(HOST)
      .first<Record<string, unknown>>();
  const age = (db: D1Database) =>
    db
      .prepare("UPDATE actions SET created_at = ?")
      .bind(new Date(Date.now() - 31 * 60_000).toISOString())
      .run();
  const changedAgain = `${HOST} changed again before server-1 answered; save it again.`;

  it("an accepted open stamps its id into pending", async () => {
    const { send, db, args } = await prepared();
    await send("POST", "/api/actions", webAction("open", args));
    expect(
      await db.prepare("SELECT pending FROM web_addresses").first(),
    ).toEqual({
      pending: JSON.stringify({
        service: "web",
        port: 8080,
        mode: "allow",
        action: "web-open",
      }),
    });
  });

  it("refuses the send when pending changes between the read and the stamp", async () => {
    const { send, db, env, args } = await prepared();
    const real = env.DB;
    env.DB = {
      prepare: (sql: string) =>
        sql.startsWith("UPDATE web_addresses SET pending = ?1")
          ? {
              bind: (...values: unknown[]) => ({
                run: async () => {
                  await real
                    .prepare("UPDATE web_addresses SET pending = ?")
                    .bind(
                      JSON.stringify({
                        service: "web",
                        port: 8080,
                        mode: "everyone",
                      }),
                    )
                    .run();
                  return real
                    .prepare(sql)
                    .bind(...values)
                    .run();
                },
              }),
            }
          : real.prepare(sql),
      batch: (statements: D1PreparedStatement[]) => real.batch(statements),
    } as unknown as D1Database;
    expect(
      await refusal(
        await send("POST", "/api/actions", webAction("open", args)),
      ),
    ).toEqual({
      status: 400,
      code: "REFUSED",
      message: `Wait for the last change to ${HOST} to finish.`,
    });
    env.DB = real;
    expect(
      await db.prepare("SELECT COUNT(*) AS n FROM actions").first(),
    ).toEqual({ n: 0 });
  });

  it("a send accepted while a prepare runs is not applied with that prepare's pending", async () => {
    const { send, db, env, fake, fetcher, args } = await prepared();
    let sent = 0;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (sent === 0 && String(input).includes("/dns_records")) {
          sent = (await send("POST", "/api/actions", webAction("open", args)))
            .status;
        }
        return fetcher(input, init);
      },
    );
    const before = await columns(db);
    expect(
      (await send("POST", "/api/web/addresses", prepare(everyone))).status,
    ).toBe(200);
    expect(sent).toBe(201);
    await settle(env, "n1", "open", HOST, true, "Opened", "web-open");
    expect(loginOf(fake)).toBe(true);
    expect(fake.records.size).toBe(0);
    expect(await columns(db)).toEqual({ ...before, message: changedAgain });
  });

  it("a late ok after a newer everyone prepare keeps the login and the columns", async () => {
    const { send, db, env, fake, args } = await prepared();
    await send("POST", "/api/actions", webAction("open", args));
    await db
      .prepare(
        "UPDATE web_addresses SET state = 'open', service = 'web', port = 8080, mode = 'allow'",
      )
      .run();
    await age(db);
    expect(
      (await send("POST", "/api/web/addresses", prepare(everyone))).status,
    ).toBe(200);
    const before = await columns(db);
    await settle(env, "n1", "open", HOST, true, "Opened", "web-open");
    expect(loginOf(fake)).toBe(true);
    expect(await columns(db)).toEqual({ ...before, message: changedAgain });
  });

  it("a late ok after a newer allow prepare does not write allow", async () => {
    const harness = await setup();
    harness.hub.online.push("n1");
    const { send, db, env } = harness;
    const { args } = (await (
      await send("POST", "/api/web/addresses", prepare(everyone))
    ).json()) as { args: Record<string, string> };
    await send("POST", "/api/actions", webAction("open", args));
    await db
      .prepare(
        "UPDATE web_addresses SET state = 'open', service = 'web', port = 8080, mode = 'everyone'",
      )
      .run();
    await age(db);
    expect((await send("POST", "/api/web/addresses", prepare())).status).toBe(
      200,
    );
    await settle(env, "n1", "open", HOST, true, "Opened", "web-open");
    expect(await columns(db)).toMatchObject({
      mode: "everyone",
      message: changedAgain,
    });
  });

  it("an allow open in flight refuses a save to everyone and a second send", async () => {
    const { send, db, fake, args } = await prepared();
    expect(
      (await send("POST", "/api/actions", webAction("open", args))).status,
    ).toBe(201);
    fake.calls.length = 0;
    const busy = {
      status: 409,
      code: "BUSY",
      message: `Wait for the last change to ${HOST} to finish.`,
    };
    expect(
      await refusal(
        await send("POST", "/api/web/addresses", prepare(everyone)),
      ),
    ).toEqual(busy);
    expect(fake.calls).toEqual([]);
    expect(
      await db.prepare("SELECT pending FROM web_addresses").first(),
    ).toEqual({
      pending: JSON.stringify({
        service: "web",
        port: 8080,
        mode: "allow",
        action: "web-open",
      }),
    });
    expect(
      await refusal(
        await send(
          "POST",
          "/api/actions",
          webAction("open", args, HOST, "web-open-2"),
        ),
      ),
    ).toEqual({ ...busy, status: 400, code: "REFUSED" });
    expect(
      (
        await send(
          "POST",
          "/api/actions",
          webAction("close", undefined, HOST, "web-close-2"),
        )
      ).status,
    ).toBe(400);
    await db
      .prepare("UPDATE actions SET created_at = ?")
      .bind(new Date(Date.now() - 31 * 60_000).toISOString())
      .run();
    expect(
      (await send("POST", "/api/web/addresses", prepare(everyone))).status,
    ).toBe(200);
  });

  it("an everyone open in flight refuses a save to allow before any login is made", async () => {
    const harness = await setup();
    harness.hub.online.push("n1");
    const { send, fake } = harness;
    const { args } = (await (
      await send("POST", "/api/web/addresses", prepare(everyone))
    ).json()) as { args: Record<string, string> };
    expect(
      (await send("POST", "/api/actions", webAction("open", args))).status,
    ).toBe(201);
    fake.calls.length = 0;
    expect((await send("POST", "/api/web/addresses", prepare())).status).toBe(
      409,
    );
    expect(fake.calls).toEqual([]);
    expect(fake.apps.size).toBe(1);
  });

  it("refuses removing or purging a stack with an address", async () => {
    const { send } = await prepared();
    for (const verb of ["remove", "purge"]) {
      const response = await send("POST", "/api/actions", {
        nodeId: "n1",
        id: `stack-${verb}`,
        kind: "stack",
        name: "blog",
        action: verb,
        title: `${verb} blog`,
        signed: signed({
          v: 1,
          id: `stack-${verb}`,
          nodeId: "n1",
          kind: "stack",
          name: "blog",
          action: verb,
          issuedAt: "2026-11-28T00:00:00.000Z",
          expiresAt: "2026-11-28T01:00:00.000Z",
          args: { to: "A".repeat(87) },
        }),
      });
      expect(await refusal(response)).toEqual({
        status: 400,
        code: "REFUSED",
        message: `Close the web address ${HOST} first.`,
      });
    }
  });
});

describe("DELETE /api/nodes/:id with web addresses", () => {
  async function opened() {
    const harness = await setup();
    const { send, db, fake } = harness;
    await send("POST", "/api/web/addresses", prepare());
    const { args } = (await (
      await send("POST", "/api/web/addresses", prepare({ name: "news" }))
    ).json()) as { args: Record<string, string> };
    const cf = new Cloudflare(fake.token);
    for (const host of [HOST, "news-server-1.example.test"]) {
      await cf.point(ZONE.id, host, args.tunnel!);
    }
    await db.prepare("UPDATE web_addresses SET state = 'open'").run();
    fake.calls.length = 0;
    return { ...harness, tunnel: args.tunnel! };
  }

  it("removes DNS, the tunnel, then the apps, then the server", async () => {
    const { send, db, fake, tunnel } = await opened();
    const response = await send("DELETE", "/api/nodes/n1");
    expect(response.status).toBe(200);
    const deletes = fake.calls
      .filter((call) => call.method === "DELETE")
      .map((call) => call.path.split("/")[3]);
    expect(deletes).toEqual([
      "dns_records",
      "dns_records",
      "cfd_tunnel",
      "cfd_tunnel",
      "access",
      "access",
    ]);
    expect(fake.records.size).toBe(0);
    expect(fake.tunnels.get(tunnel)?.deleted).toBe(true);
    expect([...fake.apps.keys()]).toEqual(["dash"]);
    expect(await db.prepare("SELECT 1 FROM nodes").first()).toBeNull();
  });

  it("keeps the server when Cloudflare refuses", async () => {
    const { send, db, fake } = await opened();
    fake.refuse(`GET /zones/${ZONE.id}/dns_records`, 500, "Internal error");
    expect(await refusal(await send("DELETE", "/api/nodes/n1"))).toEqual({
      status: 502,
      code: "CLOUDFLARE",
      message:
        "Cloudflare refused to remove server-1's web addresses: Internal error.",
    });
    expect(await db.prepare("SELECT 1 FROM nodes").first()).not.toBeNull();
    expect(
      await db.prepare("SELECT COUNT(*) AS n FROM web_addresses").first(),
    ).toEqual({ n: 2 });
  });

  it("asks for the token first when it is not set", async () => {
    const { send, db, env } = await opened();
    env.CF_API_TOKEN = undefined;
    expect(await refusal(await send("DELETE", "/api/nodes/n1"))).toEqual({
      status: 409,
      code: "NOT_SET_UP",
      message:
        "Set the Cloudflare token to remove server-1's web addresses first.",
    });
    expect(await db.prepare("SELECT 1 FROM nodes").first()).not.toBeNull();
  });

  it("asks for the token first when only a tunnel is left", async () => {
    const harness = await setup();
    const { send, db } = harness;
    await send("POST", "/api/web/addresses", prepare(everyone));
    await db.prepare("DELETE FROM web_addresses").run();
    harness.env.CF_API_TOKEN = undefined;
    expect(await refusal(await send("DELETE", "/api/nodes/n1"))).toMatchObject({
      status: 409,
      code: "NOT_SET_UP",
    });
    expect(await db.prepare("SELECT 1 FROM tunnels").first()).not.toBeNull();
  });
});
