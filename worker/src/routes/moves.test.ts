import { cipherKey, documentHash, joinBytes } from "@krynodes/protocol";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { finishMove, moveResult, sourceDone } from "../fleet/moves";
import { fromB64url, toB64url } from "../lib/b64url";
import { accessKeys, ACCESS_TEAM, signAccessToken } from "../test/access-token";
import {
  ACCOUNT,
  cloudflareFake,
  DASHBOARD_AUD,
  ZONE,
} from "../test/cloudflare";
import { addNode, ORIGIN, testEnv } from "../test/env";
import { hubHarness } from "../test/hub";
import { Cloudflare } from "../web/cloudflare";

const S1 = "11111111-1111-4111-8111-111111111111";
const S2 = "22222222-2222-4222-8222-222222222222";
const S3 = "33333333-3333-4333-8333-333333333333";
const NAMES: Record<string, string> = {
  [S1]: "server-1",
  [S2]: "server-2",
  [S3]: "server-3",
};
const HOST = "blog-server-1.example.test";
const HELLO = "hello-server-1.example.test";
const AT = "2026-11-22T00:00:00.000Z";
const RANGE = "10.88.37.0/24";
const PASSKEY = "cGsx";
const CURVE = { name: "ECDH", namedCurve: "P-256" } as const;
const encoder = new TextEncoder();
const wgKey = (n: number) => Buffer.alloc(32, n).toString("base64");
const VERIFIED = toB64url(
  new Uint8Array([...new Uint8Array(32), 5, 0, 0, 0, 1]),
);
const RECIPIENT = "A".repeat(87);
const MEASURED = {
  access: "contained",
  compose: "0".repeat(64),
  network: "8080",
  images: "a".repeat(64),
};
const LOCKED =
  "blog is moving from server-1 to server-2; wait for the move to finish.";

let jwt = "";
let certs: JsonWebKey;
const keys: Record<string, { privateKey: CryptoKey; publicKey: string }> = {};

beforeAll(async () => {
  const access = await accessKeys();
  certs = access.jwk;
  jwt = await signAccessToken(access.privateKey, {
    aud: [DASHBOARD_AUD],
    iss: `https://${ACCESS_TEAM}`,
    email: "operator@example.test",
    exp: Date.now() / 1000 + 3600,
  });
  for (const id of [S1, S2, S3]) {
    const pair = (await crypto.subtle.generateKey(CURVE, true, [
      "deriveBits",
    ])) as CryptoKeyPair;
    keys[id] = {
      privateKey: pair.privateKey,
      publicKey: toB64url(
        new Uint8Array(
          (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer,
        ),
      ),
    };
  }
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function unseal(id: string, sealed: string) {
  const body = JSON.parse(new TextDecoder().decode(fromB64url(sealed))) as {
    epk: string;
    iv: string;
    ct: string;
  };
  const epk = fromB64url(body.epk);
  const shared = await crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: await crypto.subtle.importKey("raw", epk, CURVE, false, []),
    } as unknown as SubtleCryptoDeriveKeyAlgorithm,
    keys[id]!.privateKey,
    256,
  );
  const key = await cipherKey(
    new Uint8Array(shared),
    new Uint8Array(joinBytes(epk, fromB64url(keys[id]!.publicKey))),
    new Uint8Array(encoder.encode("krynodes-seal-v1")),
    "decrypt",
  );
  return new TextDecoder().decode(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64url(body.iv) },
      key,
      fromB64url(body.ct),
    ),
  );
}

const signed = (body: object, credential = PASSKEY) =>
  JSON.stringify({
    grant: {
      grant: "e30",
      credentialId: credential,
      authenticatorData: VERIFIED,
      clientDataJSON: "e30",
      signature: "c2ln",
    },
    document: toB64url(encoder.encode(JSON.stringify(body))),
    signature: "c2ln",
  });

const signedCommand = (command: object, credential = PASSKEY) =>
  JSON.stringify({
    grant: {
      grant: "e30",
      credentialId: credential,
      authenticatorData: VERIFIED,
      clientDataJSON: "e30",
      signature: "c2ln",
    },
    command: toB64url(encoder.encode(JSON.stringify(command))),
    signature: "c2ln",
  });

const member = (id: string, host: number, extra: object = {}) => ({
  node: id,
  name: NAMES[id]!,
  address: `10.88.37.${host}`,
  key: wgKey(host),
  signer: wgKey(host + 100),
  sealKey: keys[id]!.publicKey,
  port: 51820,
  mtu: null,
  endpoint: `203.0.113.${host}:51820`,
  nat: false,
  psk: {},
  ...extra,
});

function documentOf(
  version: number,
  extra: Record<string, unknown> = {},
  members = [member(S1, 10), member(S2, 20)],
) {
  return {
    v: 1,
    version,
    range: RANGE,
    port: 51820,
    mtu: 1420,
    members: members.map((one) => ({
      ...one,
      psk: Object.fromEntries(
        members
          .filter((other) => other !== one)
          .map((other) => [other.node, "c2VhbGVk"]),
      ),
    })),
    blocked: [],
    allow: [],
    ...extra,
  };
}

const bodyOf = (document: object) =>
  new Uint8Array(encoder.encode(JSON.stringify(document)));

const SOURCE = {
  docker: "ready",
  compose: "2.29.0",
  stacks: [
    {
      project: "blog",
      own: true,
      services: [
        { service: "web", container: "blog-web-1" },
        { service: "db", container: "blog-db-1" },
      ],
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
  containers: [
    { name: "blog-web-1", project: "blog" },
    { name: "blog-db-1", project: "blog" },
    { name: "shop-web-1", project: "shop" },
  ],
  units: [],
  removed: [],
};

const EMPTY = {
  docker: "ready",
  compose: "2.29.0",
  stacks: [],
  containers: [],
  units: [],
  removed: [],
};

async function setup(options: { first?: object } = {}) {
  const fake = cloudflareFake();
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input instanceof Request ? input.url : input).includes(
        "/cdn-cgi/access/certs",
      )
        ? Response.json({ keys: [certs] })
        : fake.fetch(input, init),
  );
  const harness = testEnv({
    CF_API_TOKEN: fake.token,
    CF_ZONE: "example.test",
    ACCESS_TEAM_DOMAIN: ACCESS_TEAM,
    ACCESS_AUD: DASHBOARD_AUD,
  });
  const { db, hub } = harness;
  for (const [index, id] of [S1, S2, S3].entries()) {
    await addNode(db, id, NAMES[id], "0.7.97");
    await db
      .prepare("UPDATE nodes SET seal_key = ?1, arch = 'amd64' WHERE id = ?2")
      .bind(keys[id]!.publicKey, id)
      .run();
    await db
      .prepare(
        "INSERT INTO node_trust (node_id, version, core, access, reported_at) VALUES (?1, 1, '[]', ?2, ?3)",
      )
      .bind(id, JSON.stringify([PASSKEY]), AT)
      .run();
    await inventory(db, id, index === 0 ? SOURCE : EMPTY);
    hub.online.push(id);
  }
  const first = options.first ?? documentOf(1);
  await db.batch([
    db
      .prepare(
        "INSERT INTO network (id, cidr, port, mtu, version, created_at) VALUES (1, ?1, 51820, 1420, 1, ?2)",
      )
      .bind(RANGE, AT),
    db
      .prepare(
        "INSERT INTO network_documents (version, signed, hash, created_at) VALUES (1, ?1, ?2, ?3)",
      )
      .bind(signed(first), await documentHash(bodyOf(first)), AT),
    ...[
      [S1, 10],
      [S2, 20],
    ].map(([id, host]) =>
      db
        .prepare(
          "INSERT INTO network_members (node_id, state, key, signer, ready, address, port, since) VALUES (?1, 'in', ?2, ?3, 1, ?4, 51820, ?5)",
        )
        .bind(
          id,
          wgKey(host as number),
          wgKey((host as number) + 100),
          `10.88.37.${host}`,
          AT,
        ),
    ),
    ...[
      ["10.88.37.10", S1],
      ["10.88.37.20", S2],
    ].map(([address, id]) =>
      db
        .prepare(
          "INSERT INTO network_addresses (address, node_id) VALUES (?1, ?2)",
        )
        .bind(address, id),
    ),
  ]);
  const send = (method: string, path: string, body?: unknown) =>
    harness.call(path, {
      method,
      headers: {
        origin: ORIGIN,
        "content-type": "application/json",
        "cf-access-jwt-assertion": jwt,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { ...harness, fake, send, parent: await documentHash(bodyOf(first)) };
}

type Harness = Awaited<ReturnType<typeof setup>>;

const inventory = (db: D1Database, id: string, body: object) =>
  db
    .prepare(
      "INSERT INTO node_inventory (node_id, hash, body, updated_at) VALUES (?1, 'h', ?2, ?3) ON CONFLICT (node_id) DO UPDATE SET body = excluded.body",
    )
    .bind(id, JSON.stringify(body), AT)
    .run();

async function addresses(harness: Harness) {
  const cf = new Cloudflare(harness.fake.token);
  const tunnel = await cf.tunnel(ACCOUNT, `krynodes-${S1}`);
  await harness.db
    .prepare(
      "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(S1, tunnel, ACCOUNT, AT)
    .run();
  const aud = await cf.guard(ACCOUNT, HOST, DASHBOARD_AUD);
  for (const [hostname, mode, port] of [
    [HOST, "allow", 8080],
    [HELLO, "everyone", 80],
  ] as const) {
    await cf.point(ZONE.id, hostname, tunnel);
    await harness.db
      .prepare(
        "INSERT INTO web_addresses (hostname, node_id, project, service, port, mode, state, created_at, updated_at) VALUES (?1, ?2, 'blog', 'web', ?3, ?4, 'open', ?5, ?5)",
      )
      .bind(hostname, S1, port, mode, AT)
      .run();
  }
  return { tunnel, aud };
}

interface Prepared {
  id: string;
  receive: Record<string, string>;
  move: Record<string, string>;
}

const PREPARE = { source: S1, target: S2, project: "blog" };

async function prepared(harness: Harness, body: object = PREPARE) {
  const response = await harness.send("POST", "/api/moves", body);
  expect(response.status).toBe(201);
  return (await response.json()) as Prepared;
}

const command = (
  nodeId: string,
  id: string,
  verb: string,
  args: Record<string, string>,
  credential = PASSKEY,
  name = "blog",
) => ({
  nodeId,
  id,
  kind: "stack",
  name,
  action: verb,
  title: `Move ${name}`,
  signed: signedCommand(
    {
      v: 1,
      id,
      nodeId,
      kind: "stack",
      name,
      action: verb,
      issuedAt: AT,
      expiresAt: AT,
      args,
    },
    credential,
  ),
});

const startBody = (
  move: Prepared,
  extra: {
    receive?: Record<string, string>;
    move?: Record<string, string>;
    document?: object;
    credential?: string;
    project?: string;
  } = {},
) => ({
  receive: command(
    S2,
    `receive-${extra.project ?? 1}`,
    "receive",
    {
      ...move.receive,
      ...MEASURED,
      secret: "c2VjcmV0",
      to: RECIPIENT,
      ...extra.receive,
    },
    extra.credential,
    extra.project,
  ),
  move: command(
    S1,
    `move-${extra.project ?? 1}`,
    "move",
    { ...move.move, secret: "c2VjcmV0", to: RECIPIENT, ...extra.move },
    extra.credential,
    extra.project,
  ),
  ...(extra.document ? { document: extra.document } : {}),
});

const moved = (parent: string) =>
  documentOf(2, {
    parent,
    allow: [
      { from: { group: "laptops" }, to: { group: "servers" }, ports: "all" },
    ],
  });

async function started(withAddresses = true, document = true) {
  const harness = await setup();
  const web = withAddresses ? await addresses(harness) : null;
  const move = await prepared(harness);
  const response = await harness.send(
    "POST",
    `/api/moves/${move.id}/start`,
    startBody(move, {
      document: document
        ? {
            signed: signed(moved(harness.parent)),
            change: "Move blog to server-2",
            detail: null,
          }
        : undefined,
    }),
  );
  expect(response.status).toBe(201);
  harness.hub.calls.length = 0;
  return { ...harness, move, web };
}

const refusal = async (response: Response) => ({
  status: response.status,
  ...((await response.json()) as { code: string; message: string }),
});

const moveRow = (db: D1Database, id: string) =>
  db
    .prepare(
      "SELECT state, target_ok, source_ok, message, note FROM moves WHERE id = ?",
    )
    .bind(id)
    .first();

describe("POST /api/moves", () => {
  const cases: [
    string,
    (harness: Harness) => Promise<unknown>,
    string,
    object?,
  ][] = [
    [
      "a laptop",
      (h) =>
        h.db
          .prepare(`UPDATE nodes SET kind = 'laptop' WHERE id = '${S2}'`)
          .run(),
      "server-2 is not a server in the private network.",
    ],
    [
      "a server outside the network",
      async () => undefined,
      "server-3 is not a server in the private network.",
      { ...PREPARE, target: S3 },
    ],
    [
      "an offline end",
      async (h) => h.hub.online.splice(h.hub.online.indexOf(S2), 1),
      "server-2 is offline.",
    ],
    [
      "an old agent",
      (h) =>
        h.db
          .prepare(`UPDATE nodes SET version = '0.7.96' WHERE id = '${S2}'`)
          .run(),
      "server-2 runs an agent older than 0.7.97; update it first.",
    ],
    [
      "a 32-bit end",
      (h) =>
        h.db
          .prepare(`UPDATE nodes SET arch = 'armv7l' WHERE id = '${S1}'`)
          .run(),
      "server-1 is not a 64-bit server, so it cannot move stacks.",
    ],
    [
      "a target without Docker",
      (h) => inventory(h.db, S2, { ...EMPTY, docker: "missing" }),
      "server-2 has no Docker ready to receive blog.",
    ],
    [
      "a stack Krynodes does not run",
      async () => undefined,
      "server-1 has no stack named foreign that Krynodes runs.",
      { ...PREPARE, project: "foreign" },
    ],
    [
      "a name that runs on the target",
      (h) =>
        inventory(h.db, S2, {
          ...EMPTY,
          stacks: [{ project: "blog", own: true, services: [] }],
        }),
      "A stack named blog already runs on server-2.",
    ],
    [
      "a name in Removed on the target",
      (h) =>
        inventory(h.db, S2, {
          ...EMPTY,
          removed: [{ project: "blog", removedAt: AT }],
        }),
      "A stack named blog waits in Removed on server-2.",
    ],
    [
      "a move running on an end",
      (h) =>
        h.db
          .prepare(
            "INSERT INTO moves (id, project, source_id, target_id, prepared, state, created_at, started_at) VALUES ('m0', 'shop', ?1, ?2, '{}', 'running', ?3, ?3)",
          )
          .bind(S3, S2, new Date().toISOString())
          .run(),
      "A move is already running on server-2; wait for it to finish.",
    ],
    [
      "an address that is not open",
      async (h) => {
        await addresses(h);
        await h.db
          .prepare(
            "UPDATE web_addresses SET state = 'failed' WHERE hostname = ?",
          )
          .bind(HELLO)
          .run();
      },
      `${HELLO} is not open; open it or close it before moving blog.`,
    ],
    [
      "a busy address",
      async (h) => {
        await addresses(h);
        await h.db
          .prepare(
            "INSERT INTO actions (id, node_id, kind, name, action, title, status, created_at) VALUES ('w1', ?1, 'web', ?2, 'open', 'Open', 'sent', ?3)",
          )
          .bind(S1, HOST, new Date().toISOString())
          .run();
      },
      `Wait for the last change to ${HOST} to finish.`,
    ],
    [
      "no passkey in both access lists",
      (h) =>
        h.db
          .prepare(
            `UPDATE node_trust SET access = '["b3RoZXI"]' WHERE node_id = '${S2}'`,
          )
          .run(),
      "None of your passkeys has access to both server-1 and server-2. Change access in Passkeys.",
    ],
  ];

  for (const [what, change, message, body] of cases) {
    it(`refuses ${what}`, async () => {
      const harness = await setup();
      await change(harness);
      const response = await harness.send(
        "POST",
        "/api/moves",
        body ?? PREPARE,
      );
      expect(response.status).toBeGreaterThanOrEqual(400);
      expect(((await response.json()) as { message: string }).message).toBe(
        message,
      );
      expect(
        await harness.db
          .prepare("SELECT COUNT(*) AS n FROM moves WHERE id != 'm0'")
          .first("n"),
      ).toBe(0);
    });
  }

  it("refuses a cut member", async () => {
    const harness = await setup({
      first: documentOf(1, {}, [member(S1, 10), member(S2, 20, { cut: true })]),
    });
    expect(
      await refusal(await harness.send("POST", "/api/moves", PREPARE)),
    ).toMatchObject({
      message: "server-2 is not a server in the private network.",
    });
  });

  it("prepares the args without the secret and seals the target's tunnel", async () => {
    const harness = await setup();
    const { aud } = await addresses(harness);
    const logged: unknown[] = [];
    for (const level of ["log", "warn", "error", "info"] as const) {
      vi.spyOn(console, level).mockImplementation((...parts) => {
        logged.push(parts);
      });
    }
    const response = await harness.send("POST", "/api/moves", PREPARE);
    expect(response.status).toBe(201);
    const text = await response.text();
    const body = JSON.parse(text) as Prepared;
    const tunnel = await harness.db
      .prepare("SELECT tunnel_id FROM tunnels WHERE node_id = ?")
      .bind(S2)
      .first<string>("tunnel_id");
    expect(body.move).toEqual({ target: S2, address: "10.88.37.20" });
    expect(body.receive).toEqual({
      source: S1,
      address: "10.88.37.10",
      addresses: `${HOST}|allow|web|8080|${aud},${HELLO}|everyone|web|80|-`,
      tunnel,
      account: ACCOUNT,
      credentials: expect.any(String),
      team: "example",
    });
    expect(Object.keys(body).sort()).toEqual(["id", "move", "receive"]);
    const secret = harness.fake.tunnels.get(tunnel!)!.secret;
    expect(JSON.parse(await unseal(S2, body.receive.credentials!))).toEqual({
      AccountTag: ACCOUNT,
      TunnelID: tunnel,
      TunnelSecret: secret,
    });
    expect(text).not.toContain(secret);
    expect(JSON.stringify(logged)).not.toContain(secret);
    const dumped = JSON.stringify(
      (await harness.db.prepare("SELECT * FROM moves").all()).results,
    );
    expect(dumped).not.toContain(secret);
    expect(await moveRow(harness.db, body.id)).toEqual({
      state: "prepared",
      target_ok: null,
      source_ok: null,
      message: null,
      note: null,
    });
  });

  it("prepares a stack without addresses with no Cloudflare call", async () => {
    const harness = await setup();
    const body = await prepared(harness);
    expect(body.receive).toEqual({ source: S1, address: "10.88.37.10" });
    expect(harness.fake.calls).toHaveLength(0);
  });
});

describe("POST /api/moves/:id/start", () => {
  it("sends receive, then move, and stores the document", async () => {
    const harness = await setup();
    const move = await prepared(harness);
    harness.hub.calls.length = 0;
    const document = {
      signed: signed(moved(harness.parent)),
      change: "Move blog to server-2",
      detail: null,
    };
    const response = await harness.send(
      "POST",
      `/api/moves/${move.id}/start`,
      startBody(move, { document }),
    );
    expect(response.status).toBe(201);
    expect(await response.json()).toEqual({
      id: move.id,
      project: "blog",
      source: S1,
      target: S2,
      state: "running",
      message: null,
      note: null,
      receiveId: "receive-1",
      moveId: "move-1",
    });
    expect(
      (await (await harness.send("GET", "/api/moves?running=1")).json()) as {
        receiveId: string;
        moveId: string;
      }[],
    ).toMatchObject([
      { id: move.id, receiveId: "receive-1", moveId: "move-1" },
    ]);
    expect(
      await (await harness.send("GET", `/api/moves/${move.id}`)).json(),
    ).toMatchObject({ receiveId: "receive-1", moveId: "move-1" });
    expect(
      harness.hub.calls
        .filter((call) => call.path === "/command")
        .map((call) => [
          call.body!.nodeId,
          (call.body!.command as { action: string }).action,
        ]),
    ).toEqual([
      [S2, "receive"],
      [S1, "move"],
    ]);
    expect(
      (
        await harness.db
          .prepare("SELECT id, status FROM actions ORDER BY id")
          .all()
      ).results,
    ).toEqual([
      { id: "move-1", status: "sent" },
      { id: "receive-1", status: "sent" },
    ]);
    expect(
      await harness.db
        .prepare("SELECT receive_id, move_id, document FROM moves")
        .first(),
    ).toEqual({
      receive_id: "receive-1",
      move_id: "move-1",
      document: JSON.stringify(document),
    });
    expect(
      await harness.db.prepare("SELECT version FROM network").first("version"),
    ).toBe(1);
  });

  it("refuses changed args and leaves the move prepared", async () => {
    const harness = await setup();
    await addresses(harness);
    const move = await prepared(harness);
    for (const extra of [
      { receive: { address: "10.88.37.30" } },
      { move: { address: "10.88.37.30" } },
      { receive: { team: "other" } },
      { receive: { access: "nothing" } },
    ] as Parameters<typeof startBody>[1][]) {
      expect(
        await refusal(
          await harness.send(
            "POST",
            `/api/moves/${move.id}/start`,
            startBody(move, extra),
          ),
        ),
      ).toEqual({
        status: 400,
        code: "REFUSED",
        message: "The signed commands do not match the prepared move of blog.",
      });
    }
    const swapped = startBody(move);
    expect(
      (
        await refusal(
          await harness.send("POST", `/api/moves/${move.id}/start`, {
            ...swapped,
            receive: { ...swapped.receive, nodeId: S1 },
          }),
        )
      ).code,
    ).toBe("REFUSED");
    expect(
      harness.hub.calls.filter((call) => call.path === "/command"),
    ).toEqual([]);
    expect((await moveRow(harness.db, move.id))?.state).toBe("prepared");
  });

  it("refuses a document that does not fit and a passkey without access", async () => {
    const harness = await setup();
    const move = await prepared(harness);
    expect(
      await refusal(
        await harness.send(
          "POST",
          `/api/moves/${move.id}/start`,
          startBody(move, {
            document: {
              signed: signed(documentOf(3, { parent: harness.parent })),
              change: "Move blog to server-2",
              detail: null,
            },
          }),
        ),
      ),
    ).toEqual({
      status: 409,
      code: "VERSION_NOT_NEXT",
      message: "Someone changed the network meanwhile. Open it again.",
    });
    await harness.db
      .prepare(
        `UPDATE node_trust SET access = '["b3RoZXI","cGsx"]' WHERE node_id = '${S2}'`,
      )
      .run();
    await harness.db
      .prepare(
        `UPDATE node_trust SET access = '["cGsx"]' WHERE node_id = '${S1}'`,
      )
      .run();
    expect(
      await refusal(
        await harness.send(
          "POST",
          `/api/moves/${move.id}/start`,
          startBody(move, { credential: "b3RoZXI" }),
        ),
      ),
    ).toEqual({
      status: 400,
      code: "REFUSED",
      message:
        "This passkey has no access to server-1. Change access in Passkeys.",
    });
    expect(
      harness.hub.calls.filter((call) => call.path === "/command"),
    ).toEqual([]);
    expect(
      await harness.db.prepare("SELECT COUNT(*) AS n FROM actions").first("n"),
    ).toBe(0);
  });

  it("deletes what was sent and answers OFFLINE when a send fails", async () => {
    const harness = await setup();
    const move = await prepared(harness);
    harness.hub.online.splice(harness.hub.online.indexOf(S1), 1);
    expect(
      await refusal(
        await harness.send(
          "POST",
          `/api/moves/${move.id}/start`,
          startBody(move, {
            document: {
              signed: signed(moved(harness.parent)),
              change: "Move blog to server-2",
              detail: null,
            },
          }),
        ),
      ),
    ).toEqual({
      status: 409,
      code: "OFFLINE",
      message: "server-1 is offline.",
    });
    expect(
      await harness.db.prepare("SELECT COUNT(*) AS n FROM actions").first("n"),
    ).toBe(0);
    expect(
      await harness.db
        .prepare("SELECT state, receive_id, move_id, document FROM moves")
        .first(),
    ).toEqual({
      state: "prepared",
      receive_id: null,
      move_id: null,
      document: null,
    });
  });

  it("refuses a second start", async () => {
    const harness = await setup();
    const move = await prepared(harness);
    const path = `/api/moves/${move.id}/start`;
    expect((await harness.send("POST", path, startBody(move))).status).toBe(
      201,
    );
    expect(
      await refusal(await harness.send("POST", path, startBody(move))),
    ).toMatchObject({
      status: 409,
      code: "STARTED",
    });
  });
});

const CHECKS = [
  ["c1", S1, "blog-web-1"],
  ["c2", S1, "blog-db-1"],
  ["c3", S1, "shop-web-1"],
  ["c4", S2, "blog-web-1"],
] as const;

async function addChecks(db: D1Database) {
  for (const [id, node, container] of CHECKS) {
    await db
      .prepare(
        "INSERT INTO checks (id, node_id, container, name, state, since, created_at) VALUES (?1, ?2, ?3, ?3, 'up', ?4, ?4)",
      )
      .bind(id, node, container, AT)
      .run();
    await db
      .prepare(
        "INSERT INTO check_transitions (check_id, state, at) VALUES (?1, 'up', ?2)",
      )
      .bind(id, AT)
      .run();
  }
}

describe("finishMove and sourceDone", () => {
  it("re-homes checks and addresses, points DNS and publishes the document", async () => {
    const harness = await started();
    const { db, env, fake, hub, move } = harness;
    await addChecks(db);
    await finishMove(env, move.id, true, "blog runs on server-2.");
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect(
      (
        await db
          .prepare("SELECT id, node_id, container FROM checks ORDER BY id")
          .all()
      ).results,
    ).toEqual([
      { id: "c1", node_id: S2, container: "blog-web-1" },
      { id: "c2", node_id: S2, container: "blog-db-1" },
      { id: "c3", node_id: S1, container: "shop-web-1" },
    ]);
    expect(
      (
        await db
          .prepare("SELECT check_id FROM check_transitions ORDER BY check_id")
          .all()
      ).results,
    ).toEqual([{ check_id: "c1" }, { check_id: "c2" }, { check_id: "c3" }]);
    const target = await db
      .prepare("SELECT tunnel_id FROM tunnels WHERE node_id = ?")
      .bind(S2)
      .first<string>("tunnel_id");
    expect(
      (
        await db
          .prepare(
            "SELECT hostname, node_id, state FROM web_addresses ORDER BY hostname",
          )
          .all()
      ).results,
    ).toEqual([
      { hostname: HOST, node_id: S2, state: "open" },
      { hostname: HELLO, node_id: S2, state: "open" },
    ]);
    for (const hostname of [HOST, HELLO]) {
      expect(
        [...fake.records.values()].filter((record) => record.name === hostname),
      ).toMatchObject([
        { type: "CNAME", content: `${target}.cfargotunnel.com` },
      ]);
    }
    expect(
      await db.prepare("SELECT version FROM network").first("version"),
    ).toBe(2);
    expect(
      (await db.prepare("SELECT change FROM network_changes").all()).results,
    ).toEqual([{ change: "Move blog to server-2" }]);
    expect(
      hub.calls
        .filter((call) => call.path === "/checks")
        .map((call) => call.body!.nodeId),
    ).toEqual([S1, S2, S1, S2]);
    expect(hub.calls.filter((call) => call.path === "/document")).toEqual([
      { path: "/document", body: { version: 2 } },
    ]);
    expect(
      hub.calls
        .filter((call) => call.path === "/announce")
        .flatMap((call) => call.body!.topics as string[]),
    ).toEqual(expect.arrayContaining(["stacks", "checks", "fleet"]));
    expect(await moveRow(db, move.id)).toEqual({
      state: "running",
      target_ok: 1,
      source_ok: null,
      message: "blog runs on server-2.",
      note: null,
    });
    expect(
      await db
        .prepare("SELECT 1 AS kept FROM tunnels WHERE node_id = ?")
        .bind(S1)
        .first(),
    ).toEqual({ kept: 1 });
    await sourceDone(env, move.id, true, "blog stays stopped on server-1.");
    expect(await moveRow(db, move.id)).toEqual({
      state: "done",
      target_ok: 1,
      source_ok: 1,
      message: "blog runs on server-2.",
      note: "blog stays stopped on server-1.",
    });
    expect(
      await db
        .prepare("SELECT 1 FROM tunnels WHERE node_id = ?")
        .bind(S1)
        .first(),
    ).toBeNull();
    expect(fake.tunnels.get(harness.web!.tunnel)!.deleted).toBe(true);
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect(
      await db.prepare("SELECT version FROM network").first("version"),
    ).toBe(2);
  });

  it("drops the source's tunnel only after both results, source first", async () => {
    const { db, env, fake, move, web } = await started();
    await sourceDone(env, move.id, true, "blog stays stopped on server-1.");
    expect((await moveRow(db, move.id))?.state).toBe("running");
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(false);
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect((await moveRow(db, move.id))?.state).toBe("done");
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(true);
  });

  it("a failed receive keeps everything on the source and drops the target's tunnel", async () => {
    const { db, env, fake, move, web } = await started();
    await addChecks(db);
    const target = await db
      .prepare("SELECT tunnel_id FROM tunnels WHERE node_id = ?")
      .bind(S2)
      .first<string>("tunnel_id");
    const documentOfMove = () =>
      db
        .prepare("SELECT document FROM moves WHERE id = ?")
        .bind(move.id)
        .first<string | null>("document");
    expect(await documentOfMove()).not.toBeNull();
    await finishMove(env, move.id, false, "server-2 already uses port 8080.");
    expect(await documentOfMove()).toBeNull();
    expect(
      await db
        .prepare("SELECT 1 FROM tunnels WHERE node_id = ?")
        .bind(S2)
        .first(),
    ).toBeNull();
    expect(fake.tunnels.get(target!)!.deleted).toBe(true);
    await sourceDone(env, move.id, true, "blog runs again on server-1.");
    expect(await moveRow(db, move.id)).toEqual({
      state: "failed",
      target_ok: 0,
      source_ok: 1,
      message: "server-2 already uses port 8080.",
      note: "blog runs again on server-1.",
    });
    expect(
      (await db.prepare("SELECT DISTINCT node_id FROM web_addresses").all())
        .results,
    ).toEqual([{ node_id: S1 }]);
    expect(
      await db
        .prepare("SELECT node_id FROM checks WHERE id = 'c1'")
        .first("node_id"),
    ).toBe(S1);
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(false);
    expect(
      await db.prepare("SELECT version FROM network").first("version"),
    ).toBe(1);
  });

  it("a Cloudflare refusal marks that address failed", async () => {
    const { db, env, fake, move } = await started();
    fake.scripted.set(`POST /zones/${ZONE.id}/dns_records`, {
      status: 400,
      body: {
        success: false,
        errors: [{ code: 1, message: "Record quota exceeded" }],
      },
    });
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect(
      await db
        .prepare("SELECT state, message FROM web_addresses WHERE hostname = ?")
        .bind(HOST)
        .first(),
    ).toEqual({
      state: "failed",
      message: `${HOST} is set on server-2, but Cloudflare refused: Record quota exceeded. Save it again.`,
    });
  });

  it("a stale document keeps the rules and sets the note", async () => {
    const harness = await started();
    const { db, env, move, parent } = harness;
    const other = documentOf(2, { parent });
    expect(
      (
        await harness.send("POST", "/api/network/document", {
          signed: signed(other),
          change: "Change the network",
          detail: null,
        })
      ).status,
    ).toBe(200);
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect(
      await db.prepare("SELECT version FROM network").first("version"),
    ).toBe(2);
    expect(
      await db
        .prepare("SELECT signed FROM network_documents WHERE version = 2")
        .first("signed"),
    ).toBe(signed(other));
    expect((await moveRow(db, move.id))?.note).toBe(
      "Connections changed during the move, so the rules that reach blog still name server-1; change them in Connections.",
    );
    await finishMove(env, move.id, true, "blog runs on server-2.");
    expect((await moveRow(db, move.id))?.note).toBe(
      "Connections changed during the move, so the rules that reach blog still name server-1; change them in Connections.",
    );
  });

  it("after the move the target saves the address under its kept hostname", async () => {
    const harness = await started();
    const { db, env, move, send } = harness;
    await finishMove(env, move.id, true, "blog runs on server-2.");
    await sourceDone(env, move.id, true, "blog stays stopped on server-1.");
    await inventory(db, S2, {
      ...EMPTY,
      stacks: [SOURCE.stacks[0], SOURCE.stacks[1]],
    });
    await db
      .prepare(
        "INSERT INTO web_addresses (hostname, node_id, project, service, port, mode, state, created_at, updated_at) VALUES ('shop-server-1.example.test', ?1, 'shop', 'web', 80, 'everyone', 'open', ?2, ?2)",
      )
      .bind(S1, AT)
      .run();
    const save = (hostname: string) =>
      send("POST", "/api/web/addresses", {
        nodeId: S2,
        project: "blog",
        service: "web",
        port: 8080,
        mode: "everyone",
        name: "blog",
        hostname,
      });
    const response = await save(HOST);
    expect(response.status).toBe(200);
    expect(((await response.json()) as { hostname: string }).hostname).toBe(
      HOST,
    );
    expect(await refusal(await save("shop-server-1.example.test"))).toEqual({
      status: 400,
      code: "REFUSED",
      message: "shop-server-1.example.test is not a web address on server-2.",
    });
  });
});

describe("results through the hub", () => {
  it("a finishMove that throws once runs again on the resent result", async () => {
    const { db, env, move } = await started();
    await addChecks(db);
    const failing = { batch: true };
    const flaky = {
      prepare: db.prepare.bind(db),
      batch: (statements: Parameters<D1Database["batch"]>[0]) => {
        if (failing.batch) {
          failing.batch = false;
          return Promise.reject(new Error("D1 is away"));
        }
        return db.batch(statements);
      },
    } as unknown as D1Database;
    const { connect, say, settled } = hubHarness(flaky, {
      CF_API_TOKEN: env.CF_API_TOKEN,
      CF_ZONE: env.CF_ZONE,
      ACCESS_TEAM_DOMAIN: env.ACCESS_TEAM_DOMAIN,
      ACCESS_AUD: env.ACCESS_AUD,
    });
    const target = connect(S2);
    const source = connect(S1);
    await settled();
    const result = {
      type: "result",
      id: "receive-1",
      ok: true,
      message: "blog runs on server-2.",
    };
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    await expect(say(target, result)).rejects.toThrow("D1 is away");
    expect(target.replies().filter((one) => one.type === "ack")).toEqual([]);
    expect(
      await db
        .prepare("SELECT status FROM actions WHERE id = 'receive-1'")
        .first("status"),
    ).toBe("done");
    await say(target, result);
    expect(target.replies().filter((one) => one.type === "ack")).toEqual([
      { type: "ack", id: "receive-1" },
    ]);
    expect(
      await db
        .prepare("SELECT node_id FROM checks WHERE id = 'c1'")
        .first("node_id"),
    ).toBe(S2);
    expect(target.replies()).toContainEqual({
      type: "checks",
      names: ["blog-db-1", "blog-web-1"],
    });
    expect(source.replies()).toContainEqual({
      type: "checks",
      names: ["shop-web-1"],
    });
    await say(source, {
      type: "result",
      id: "move-1",
      ok: true,
      message: "blog stays stopped on server-1.",
    });
    expect(await moveRow(db, move.id)).toMatchObject({
      state: "done",
      target_ok: 1,
      source_ok: 1,
    });
    expect(source.replies()).toContainEqual({ type: "ack", id: "move-1" });
  });
});

describe("locks", () => {
  const action = (
    nodeId: string,
    kind: string,
    name: string,
    verb: string,
    args?: Record<string, string>,
  ) => ({
    nodeId,
    id: `${kind}-${verb}-${nodeId.slice(0, 1)}-${name}`,
    kind,
    name,
    action: verb,
    title: "Act",
    signed: signedCommand({
      v: 1,
      id: `${kind}-${verb}-${nodeId.slice(0, 1)}-${name}`,
      nodeId,
      kind,
      name,
      action: verb,
      issuedAt: AT,
      expiresAt: AT,
      ...(args ? { args } : {}),
    }),
  });

  it("refuses move and receive sent as actions", async () => {
    const { send } = await setup();
    for (const verb of ["move", "receive"]) {
      expect(
        await refusal(
          await send("POST", "/api/actions", action(S1, "stack", "blog", verb)),
        ),
      ).toEqual({
        status: 400,
        code: "REFUSED",
        message: "Start a move from the Move dialog.",
      });
    }
  });

  it("refuses what a running move holds on both ends and nothing else", async () => {
    const { send } = await started();
    const locked = [
      action(S1, "stack", "blog", "stop", { to: RECIPIENT }),
      action(S2, "stack", "blog", "start", { to: RECIPIENT }),
      action(S1, "container", "blog-web-1", "restart", { to: RECIPIENT }),
      action(S2, "container", "blog-db-1", "stop", { to: RECIPIENT }),
      action(S2, "agent", "server-2", "update"),
      action(S1, "agent", "server-1", "remove"),
      action(S1, "host", "server-1", "restart"),
      action(S1, "web", HOST, "close"),
    ];
    for (const one of locked) {
      expect(await refusal(await send("POST", "/api/actions", one))).toEqual({
        status: 409,
        code: "MOVING",
        message: LOCKED,
      });
    }
    const free = [
      action(S1, "stack", "blog", "measure", { to: RECIPIENT }),
      action(S1, "stack", "blog", "logs", { lines: "100", to: RECIPIENT }),
      action(S1, "stack", "blog", "read", { to: RECIPIENT }),
      action(S1, "stack", "blog", "cancel", { to: RECIPIENT }),
      action(S1, "stack", "shop", "stop", { to: RECIPIENT }),
      action(S1, "container", "shop-web-1", "restart", { to: RECIPIENT }),
      action(S3, "host", "server-3", "restart"),
    ];
    for (const one of free) {
      expect((await send("POST", "/api/actions", one)).status).toBe(201);
    }
  });
});

describe("silence", () => {
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

  it("a move action is still running after 2 hours, and silent after a day", async () => {
    const { db, send } = await setup();
    for (const [id, kind, verb, at] of [
      ["a1", "stack", "move", ago(2 * 3600_000)],
      ["a2", "stack", "receive", ago(2 * 3600_000)],
      ["a3", "host", "restart", ago(2 * 3600_000)],
      ["a4", "stack", "move", ago(25 * 3600_000)],
    ] as const) {
      await db
        .prepare(
          "INSERT INTO actions (id, node_id, kind, name, action, title, status, created_at) VALUES (?1, ?2, ?3, 'blog', ?4, 'Act', 'sent', ?5)",
        )
        .bind(id, S1, kind, verb, at)
        .run();
    }
    const read = async (id: string) =>
      (await (await send("GET", `/api/actions/${id}`)).json()) as {
        status: string;
        message: string | null;
      };
    expect(await read("a1")).toMatchObject({ status: "sent", message: null });
    expect(await read("a2")).toMatchObject({ status: "sent", message: null });
    expect(await read("a3")).toMatchObject({
      status: "failed",
      message: "No answer from server-1.",
    });
    expect(await read("a4")).toMatchObject({
      status: "failed",
      message: "No answer from server-1.",
    });
  });

  it("a move unheard for a day says so and no longer blocks", async () => {
    const harness = await setup();
    const { db, send } = harness;
    await db
      .prepare(
        "INSERT INTO moves (id, project, source_id, target_id, prepared, state, created_at, started_at) VALUES ('m0', 'blog', ?1, ?2, ?3, 'running', ?4, ?4)",
      )
      .bind(
        S1,
        S2,
        JSON.stringify({ containers: ["blog-web-1"], hostnames: [] }),
        ago(25 * 3600_000),
      )
      .run();
    const lost = {
      id: "m0",
      project: "blog",
      source: S1,
      target: S2,
      state: "running",
      message:
        "Krynodes did not hear how this move ended; look at server-2 before starting blog on server-1.",
      note: null,
      receiveId: null,
      moveId: null,
    };
    expect(await (await send("GET", "/api/moves/m0")).json()).toEqual(lost);
    expect(await (await send("GET", "/api/moves?running=1")).json()).toEqual([
      lost,
    ]);
    expect(
      (
        await send("POST", "/api/actions", {
          nodeId: S1,
          id: "h1",
          kind: "host",
          name: "server-1",
          action: "restart",
          title: "Restart",
          signed: "c2lnbmVk",
        })
      ).status,
    ).toBe(201);
    await prepared(harness);
    expect(await refusal(await send("GET", "/api/moves/nope"))).toMatchObject({
      status: 404,
    });
  });
});

describe("order and clocks", () => {
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  const tunnelKept = (db: D1Database) =>
    db
      .prepare("SELECT 1 AS kept FROM tunnels WHERE node_id = ?")
      .bind(S1)
      .first();
  const pointedAt = async (harness: Harness) => {
    const target = await harness.db
      .prepare("SELECT tunnel_id FROM tunnels WHERE node_id = ?")
      .bind(S2)
      .first<string>("tunnel_id");
    for (const hostname of [HOST, HELLO]) {
      expect(
        [...harness.fake.records.values()].filter(
          (record) => record.name === hostname,
        ),
      ).toMatchObject([
        { type: "CNAME", content: `${target}.cfargotunnel.com` },
      ]);
    }
  };

  it("a finish that throws after the re-home completes on the resend even after the source answered", async () => {
    const harness = await started();
    const { db, env, fake, hub, move, web } = harness;
    let batches = 0;
    env.DB = {
      prepare: db.prepare.bind(db),
      batch: (statements: Parameters<D1Database["batch"]>[0]) =>
        ++batches === 2
          ? Promise.reject(new Error("D1 is away"))
          : db.batch(statements),
    } as unknown as D1Database;
    await expect(
      finishMove(env, move.id, true, "blog runs on server-2."),
    ).rejects.toThrow("D1 is away");
    env.DB = db;
    expect(await moveRow(db, move.id)).toMatchObject({
      state: "running",
      target_ok: null,
    });
    await sourceDone(env, move.id, true, "blog stays stopped on server-1.");
    expect((await moveRow(db, move.id))?.state).toBe("running");
    expect(await tunnelKept(db)).toEqual({ kept: 1 });
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(false);
    expect(hub.calls.filter((call) => call.path === "/checks")).toEqual([]);
    await moveResult(env, S2, "receive-1", true, "blog runs on server-2.");
    expect(await moveRow(db, move.id)).toMatchObject({
      state: "done",
      target_ok: 1,
      source_ok: 1,
    });
    expect(
      await db.prepare("SELECT version FROM network").first("version"),
    ).toBe(2);
    expect(
      hub.calls
        .filter((call) => call.path === "/checks")
        .map((call) => call.body!.nodeId),
    ).toEqual([S1, S2]);
    await pointedAt(harness);
    expect(await tunnelKept(db)).toBeNull();
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(true);
  });

  it("a source result while DNS is being pointed does not drop the source's tunnel first", async () => {
    const harness = await started();
    const { db, env, fake, move, web } = harness;
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let reached = () => {};
    const waiting = new Promise<void>((resolve) => {
      reached = resolve;
    });
    const inner = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = new Request(input, init);
        if (request.method === "POST" && request.url.includes("/dns_records")) {
          reached();
          await gate;
        }
        return inner(request);
      },
    );
    const finishing = finishMove(env, move.id, true, "blog runs on server-2.");
    await waiting;
    await sourceDone(env, move.id, true, "blog stays stopped on server-1.");
    expect((await moveRow(db, move.id))?.state).toBe("running");
    expect(await tunnelKept(db)).toEqual({ kept: 1 });
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(false);
    release();
    await finishing;
    expect((await moveRow(db, move.id))?.state).toBe("done");
    await pointedAt(harness);
    expect(fake.tunnels.get(web!.tunnel)!.deleted).toBe(true);
  });

  it("refuses to start a move prepared more than an hour ago", async () => {
    const harness = await setup();
    const move = await prepared(harness);
    await harness.db
      .prepare("UPDATE moves SET created_at = ?")
      .bind(ago(2 * 3600_000))
      .run();
    expect(
      await refusal(
        await harness.send(
          "POST",
          `/api/moves/${move.id}/start`,
          startBody(move),
        ),
      ),
    ).toEqual({
      status: 409,
      code: "STALE",
      message: "This move was prepared too long ago; measure it again.",
    });
    expect(
      harness.hub.calls.filter((call) => call.path === "/command"),
    ).toEqual([]);
    expect(
      await harness.db.prepare("SELECT COUNT(*) AS n FROM actions").first("n"),
    ).toBe(0);
  });

  it("the day counts from the start, not the prepare", async () => {
    const { db, send } = await setup();
    await db
      .prepare(
        "INSERT INTO moves (id, project, source_id, target_id, prepared, state, created_at, started_at) VALUES ('m0', 'blog', ?1, ?2, ?3, 'running', ?4, ?5)",
      )
      .bind(
        S1,
        S2,
        JSON.stringify({ containers: ["blog-web-1"], hostnames: [] }),
        ago(25 * 3600_000),
        ago(60_000),
      )
      .run();
    expect(
      (
        (await (await send("GET", "/api/moves/m0")).json()) as {
          message: unknown;
        }
      ).message,
    ).toBeNull();
    expect(
      (await refusal(await send("POST", "/api/moves", PREPARE))).message,
    ).toBe("A move is already running on server-1; wait for it to finish.");
    expect(
      await refusal(
        await send("POST", "/api/actions", {
          nodeId: S1,
          id: "h1",
          kind: "host",
          name: "server-1",
          action: "restart",
          title: "Restart",
          signed: "c2lnbmVk",
        }),
      ),
    ).toEqual({ status: 409, code: "MOVING", message: LOCKED });
  });

  it("of two starts that share an end, only one runs", async () => {
    const harness = await setup();
    const blog = await prepared(harness);
    const shop = await prepared(harness, { ...PREPARE, project: "shop" });
    expect(
      (
        await harness.send(
          "POST",
          `/api/moves/${blog.id}/start`,
          startBody(blog),
        )
      ).status,
    ).toBe(201);
    const db = harness.env.DB;
    let hidden = 0;
    harness.env.DB = {
      prepare: (sql: string) =>
        sql.includes("m.started_at > ?2") && hidden++ < 2
          ? { bind: () => ({ all: async () => ({ results: [] }) }) }
          : db.prepare(sql),
      batch: db.batch.bind(db),
    } as unknown as D1Database;
    const response = await harness.send(
      "POST",
      `/api/moves/${shop.id}/start`,
      startBody(shop, { project: "shop" }),
    );
    harness.env.DB = db;
    expect(hidden).toBe(3);
    expect(await refusal(response)).toEqual({
      status: 409,
      code: "BUSY",
      message: "A move is already running on server-1; wait for it to finish.",
    });
    expect(
      await db
        .prepare("SELECT state, started_at FROM moves WHERE id = ?")
        .bind(shop.id)
        .first(),
    ).toEqual({ state: "prepared", started_at: null });
    expect(
      (await db.prepare("SELECT id FROM actions ORDER BY id").all()).results,
    ).toEqual([{ id: "move-1" }, { id: "receive-1" }]);
    expect(
      harness.hub.calls.filter((call) => call.path === "/command"),
    ).toHaveLength(2);
  });

  it("the web save refuses a moving stack's addresses and leaves other stacks free", async () => {
    const { db, fake, send } = await started();
    const before = fake.calls.length;
    const save = (extra: Record<string, unknown>) =>
      send("POST", "/api/web/addresses", {
        nodeId: S1,
        project: "blog",
        service: "web",
        port: 8080,
        mode: "everyone",
        name: "blog",
        ...extra,
      });
    for (const extra of [{ hostname: HOST }, { name: "fresh" }]) {
      expect(await refusal(await save(extra))).toEqual({
        status: 409,
        code: "MOVING",
        message: LOCKED,
      });
    }
    expect(fake.calls).toHaveLength(before);
    expect(
      await db
        .prepare("SELECT pending FROM web_addresses WHERE hostname = ?")
        .bind(HOST)
        .first("pending"),
    ).toBeNull();
    expect((await save({ project: "shop", name: "shop" })).status).toBe(200);
  });
});
