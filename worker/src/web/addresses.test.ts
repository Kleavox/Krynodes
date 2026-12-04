import { afterEach, describe, expect, it, vi } from "vitest";

import type { Env } from "../env";
import {
  ACCOUNT,
  cloudflareFake,
  DASHBOARD_AUD,
  ZONE,
} from "../test/cloudflare";
import { freshDb } from "../test/db";
import { addNode } from "../test/env";
import { hubHarness } from "../test/hub";
import worker from "../index";
import { connectorWatch, settle, tokenNotice } from "./addresses";
import { Cloudflare } from "./cloudflare";

const HOST = "blog-server-1.example.test";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function setup(
  row: {
    state?: string;
    mode?: string | null;
    pending?: Record<string, unknown> | null;
    guarded?: boolean;
    pointed?: boolean;
  } = {},
) {
  const fake = cloudflareFake();
  vi.stubGlobal("fetch", fake.fetch);
  const db = freshDb();
  await addNode(db, "n1", "server-1");
  const cf = new Cloudflare(fake.token);
  const tunnel = await cf.tunnel(ACCOUNT, "krynodes-n1");
  await db
    .prepare(
      "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n1', ?, ?, '2026-11-28T00:00:00.000Z')",
    )
    .bind(tunnel, ACCOUNT)
    .run();
  if (row.guarded) await cf.guard(ACCOUNT, HOST, DASHBOARD_AUD);
  if (row.pointed) await cf.point(ZONE.id, HOST, tunnel);
  const state = row.state ?? "opening";
  await db
    .prepare(
      "INSERT INTO web_addresses (hostname, node_id, project, service, port, mode, state, pending, created_at, updated_at) VALUES (?1, 'n1', 'blog', ?2, ?3, ?4, ?5, ?6, '2026-11-28T00:00:00.000Z', '2026-11-28T00:00:00.000Z')",
    )
    .bind(
      HOST,
      state === "opening" ? null : "web",
      state === "opening" ? null : 8080,
      row.mode ?? null,
      state,
      row.pending === null
        ? null
        : JSON.stringify(
            row.pending ?? {
              service: "web",
              port: 8080,
              mode: "allow",
              action: "a1",
            },
          ),
    )
    .run();
  fake.calls.length = 0;
  const env = {
    DB: db,
    PUBLIC_ORIGIN: "https://kry.example.test",
    CF_API_TOKEN: fake.token,
    CF_ZONE: " Example.TEST ",
    ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
    ACCESS_AUD: DASHBOARD_AUD,
  } as unknown as Env;
  const read = () =>
    db
      .prepare(
        "SELECT service, port, mode, state, pending, message FROM web_addresses WHERE hostname = ?",
      )
      .bind(HOST)
      .first();
  const app = () =>
    [...fake.apps.values()].some((one) => one.name === `krynodes ${HOST}`);
  const dns = () =>
    [...fake.records.values()].filter((record) => record.name === HOST);
  const order = (method: string, part: string) =>
    fake.calls.findIndex(
      (call) => call.method === method && call.path.includes(part),
    );
  return { fake, db, env, tunnel, read, app, dns, order };
}

describe("settle", () => {
  it("open ok for allow points DNS and keeps the app", async () => {
    const { env, tunnel, read, app, dns } = await setup({ guarded: true });
    await settle(env, "n1", "open", HOST, true, "Opened", "a1");
    expect(dns()).toMatchObject([
      { type: "CNAME", content: `${tunnel}.cfargotunnel.com`, proxied: true },
    ]);
    expect(app()).toBe(true);
    expect(await read()).toEqual({
      service: "web",
      port: 8080,
      mode: "allow",
      state: "open",
      pending: null,
      message: null,
    });
  });

  it("open ok for everyone on an allow row removes the app after DNS", async () => {
    const { env, read, app, dns, order } = await setup({
      state: "open",
      mode: "allow",
      guarded: true,
      pointed: true,
      pending: { service: "web", port: 8080, mode: "everyone", action: "a1" },
    });
    await settle(env, "n1", "open", HOST, true, "Opened", "a1");
    expect(app()).toBe(false);
    expect(dns()).toHaveLength(1);
    expect(order("GET", "/dns_records")).toBeGreaterThanOrEqual(0);
    expect(order("GET", "/dns_records")).toBeLessThan(
      order("DELETE", "/access/apps/"),
    );
    expect(await read()).toMatchObject({ mode: "everyone", state: "open" });
  });

  it("open failed for a new allow row removes the app and the row", async () => {
    const { env, read, app, dns } = await setup({ guarded: true });
    await settle(
      env,
      "n1",
      "open",
      HOST,
      false,
      "cloudflared did not connect",
      "a1",
    );
    expect(app()).toBe(false);
    expect(dns()).toHaveLength(0);
    expect(await read()).toBeNull();
  });

  it("open failed for an open row changing to everyone keeps the app", async () => {
    const { env, read, app, fake } = await setup({
      state: "open",
      mode: "allow",
      guarded: true,
      pointed: true,
      pending: { service: "web", port: 8080, mode: "everyone", action: "a1" },
    });
    await settle(
      env,
      "n1",
      "open",
      HOST,
      false,
      "The config was refused.",
      "a1",
    );
    expect(app()).toBe(true);
    expect(fake.calls.filter((call) => call.method !== "GET")).toEqual([]);
    expect(await read()).toEqual({
      service: "web",
      port: 8080,
      mode: "allow",
      state: "open",
      pending: null,
      message: "The config was refused.",
    });
  });

  it("an open result for another or no pending changes nothing but the message", async () => {
    for (const pending of [
      null,
      { service: "app", port: 9090, mode: "everyone", action: "a2" },
      { service: "app", port: 9090, mode: "allow" },
    ]) {
      for (const ok of [true, false]) {
        const { env, read, app, dns, fake } = await setup({
          state: "open",
          mode: pending?.mode === "allow" ? "everyone" : "allow",
          guarded: true,
          pointed: true,
          pending,
        });
        const before = await read();
        await settle(env, "n1", "open", HOST, ok, "Opened", "a1");
        expect(fake.calls.filter((call) => call.method !== "GET")).toEqual([]);
        expect(app()).toBe(true);
        expect(dns()).toHaveLength(1);
        expect(await read()).toEqual({
          ...before,
          message: `${HOST} changed again before server-1 answered; save it again.`,
        });
      }
    }
  });

  it("a late failure for a new row keeps the row and its login", async () => {
    const { env, read, app } = await setup({
      guarded: true,
      pending: { service: "web", port: 8080, mode: "allow", action: "a2" },
    });
    await settle(env, "n1", "open", HOST, false, "Timed out", "a1");
    expect(app()).toBe(true);
    expect(await read()).toMatchObject({ state: "opening" });
  });

  it("close ok removes DNS before the app, then the row", async () => {
    const { env, read, app, dns, order } = await setup({
      state: "open",
      mode: "allow",
      guarded: true,
      pointed: true,
      pending: null,
    });
    await settle(env, "n1", "close", HOST, true, "Closed", "a1");
    expect(dns()).toHaveLength(0);
    expect(app()).toBe(false);
    expect(order("DELETE", "/dns_records/")).toBeGreaterThanOrEqual(0);
    expect(order("DELETE", "/dns_records/")).toBeLessThan(
      order("DELETE", "/access/apps/"),
    );
    expect(await read()).toBeNull();
  });

  it("close failed keeps everything and sets the message", async () => {
    const { env, read, app, dns, fake } = await setup({
      state: "open",
      mode: "allow",
      guarded: true,
      pointed: true,
      pending: null,
    });
    await settle(env, "n1", "close", HOST, false, "Docker is stopped.", "a1");
    expect(fake.calls).toEqual([]);
    expect(app()).toBe(true);
    expect(dns()).toHaveLength(1);
    expect(await read()).toMatchObject({
      state: "open",
      message: "Docker is stopped.",
    });
  });

  it("a DNS error keeps the row and the app and says so", async () => {
    const { env, read, app, dns, fake } = await setup({ guarded: true });
    fake.refuse(`POST /zones/${ZONE.id}/dns_records`, 500, "Internal error");
    await settle(env, "n1", "open", HOST, true, "Opened", "a1");
    expect(app()).toBe(true);
    expect(dns()).toHaveLength(0);
    expect(await read()).toEqual({
      service: "web",
      port: 8080,
      mode: "allow",
      state: "failed",
      pending: null,
      message: `${HOST} is set on server-1, but Cloudflare refused: Internal error. Save it again.`,
    });
  });

  it("a Cloudflare error on close keeps the app", async () => {
    const { env, read, app } = await setup({
      state: "open",
      mode: "allow",
      guarded: true,
      pointed: true,
      pending: null,
    });
    vi.stubGlobal("fetch", async () => new Response("down", { status: 502 }));
    await settle(env, "n1", "close", HOST, true, "Closed", "a1");
    expect(app()).toBe(true);
    expect(await read()).toMatchObject({
      state: "open",
      message: `${HOST} is set on server-1, but Cloudflare refused: Cloudflare answered 502. Close it again.`,
    });
  });

  it("the hub settles a finished web action and announces stacks", async () => {
    const { db, env, dns } = await setup({ guarded: true });
    await db
      .prepare(
        "INSERT INTO actions (id, node_id, kind, name, action, title, status, created_at) VALUES ('a1', 'n1', 'web', ?, 'open', 'Open', 'sent', ?)",
      )
      .bind(HOST, new Date().toISOString())
      .run();
    const { connect, watch, say } = hubHarness(db, env);
    const ws = connect("n1");
    const dashboard = watch();
    const result = { type: "result", id: "a1", ok: true, message: "Opened" };
    await say(ws, result);
    expect(dns()).toHaveLength(1);
    expect(dashboard.replies()).toContainEqual({
      type: "changed",
      topics: ["stacks"],
    });
    await db.prepare("DELETE FROM web_addresses").run();
    await say(ws, { ...result, ok: false });
    expect(ws.replies()).toEqual([
      { type: "ack", id: "a1" },
      { type: "ack", id: "a1" },
    ]);
  });
});

const mailEnv = (env: Env) => {
  const send = vi.fn(
    async (_message: { subject: string; text: string }) => undefined,
  );
  Object.assign(env, {
    EMAIL: { send },
    ALERT_EMAIL: "owner@example.test",
    FROM_EMAIL: "kry@example.test",
    PUBLIC_ORIGIN: "https://kry.example.test",
  });
  return send;
};

describe("tokenNotice", () => {
  const setting = (db: D1Database, key: string) =>
    db
      .prepare("SELECT value FROM settings WHERE key = ?")
      .bind(key)
      .first<{ value: string }>();

  it("mails once within 30 days and not again for the same date", async () => {
    const { env, db, fake } = await setup();
    const send = mailEnv(env);
    await tokenNotice(env, Date.parse("2027-09-04T00:00:00Z"));
    expect(send).not.toHaveBeenCalled();
    expect(await setting(db, "cloudflare_token_expires")).toEqual({
      value: fake.expiresOn,
    });
    await tokenNotice(env, Date.parse("2027-09-06T00:00:00Z"));
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]).toMatchObject([
      {
        to: "owner@example.test",
        text: expect.stringContaining(
          "The Cloudflare token for Krynodes expires on 2027-10-05 00:00 UTC. Make a new one with the same permissions and set it with wrangler secret put CF_API_TOKEN.",
        ),
      },
    ]);
    await tokenNotice(env, Date.parse("2027-09-20T00:00:00Z"));
    expect(send).toHaveBeenCalledTimes(1);
    fake.expiresOn = "2027-10-06T00:00:00Z";
    await tokenNotice(env, Date.parse("2027-09-20T00:00:00Z"));
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("does not count a mail it could not send", async () => {
    const { env, db } = await setup();
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    await tokenNotice(env, Date.parse("2027-09-20T00:00:00Z"));
    expect(await setting(db, "cloudflare_token_mailed")).toBeNull();
    const send = mailEnv(env);
    await tokenNotice(env, Date.parse("2027-09-20T00:00:00Z"));
    expect(send).toHaveBeenCalledTimes(1);
    expect(await setting(db, "cloudflare_token_mailed")).not.toBeNull();
  });

  it("does nothing without a token", async () => {
    const { env, db, fake } = await setup();
    const send = mailEnv(env);
    delete (env as { CF_API_TOKEN?: string }).CF_API_TOKEN;
    await tokenNotice(env, Date.parse("2027-10-01T00:00:00Z"));
    expect(fake.calls).toEqual([]);
    expect(send).not.toHaveBeenCalled();
    expect(await setting(db, "cloudflare_token_expires")).toBeNull();
  });
});

const SECOND =
  "2 connectors are attached to the Cloudflare tunnel of server-1; only the server itself should be. Someone holding the Cloudflare token may be receiving its web traffic. Revoke the token under My Profile → API Tokens, put a new one in with wrangler secret put CF_API_TOKEN, then close every web address on server-1: closing the last one deletes the tunnel and every connector on it. Opening an address again makes a new tunnel.";

const watched = (db: D1Database) =>
  db.prepare("SELECT extra, alerted FROM tunnels WHERE node_id = 'n1'").first();

describe("connectorWatch", () => {
  it("mails once after two checks in a row see a second connector", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    const connectors = (count: number) => {
      fake.tunnels.get(tunnel)!.connections = count;
    };
    connectors(2);
    await connectorWatch(env);
    expect(send).not.toHaveBeenCalled();
    expect(await watched(db)).toEqual({ extra: 1, alerted: 0 });
    await connectorWatch(env);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]![0]).toMatchObject({
      to: "owner@example.test",
      subject: "[Krynodes] A second connector on server-1's tunnel",
      text: expect.stringContaining(SECOND),
    });
    expect(await watched(db)).toEqual({ extra: 2, alerted: 1 });
    await connectorWatch(env);
    expect(send).toHaveBeenCalledTimes(1);
    connectors(1);
    await connectorWatch(env);
    expect(await watched(db)).toEqual({ extra: 0, alerted: 0 });
    connectors(2);
    await connectorWatch(env);
    expect(send).toHaveBeenCalledTimes(1);
    await connectorWatch(env);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("names the server by its current name", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    fake.tunnels.get(tunnel)!.connections = 3;
    await db.prepare("UPDATE tunnels SET extra = 1 WHERE node_id = 'n1'").run();
    await db
      .prepare("UPDATE nodes SET name = 'server-9' WHERE id = 'n1'")
      .run();
    await connectorWatch(env);
    expect(send.mock.calls[0]![0]).toMatchObject({
      subject: "[Krynodes] A second connector on server-9's tunnel",
      text: expect.stringContaining(
        "3 connectors are attached to the Cloudflare tunnel of server-9;",
      ),
    });
  });

  it("does nothing while the Worker is not set up", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    fake.tunnels.get(tunnel)!.connections = 2;
    delete (env as { CF_ZONE?: string }).CF_ZONE;
    await connectorWatch(env);
    await connectorWatch(env);
    expect(fake.calls).toEqual([]);
    expect(send).not.toHaveBeenCalled();
    expect(await watched(db)).toEqual({ extra: 0, alerted: 0 });
  });

  it("an error on one tunnel does not stop the others", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    const errors = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    await addNode(db, "n2", "server-2");
    const other = await new Cloudflare(fake.token).tunnel(
      ACCOUNT,
      "krynodes-n2",
    );
    await db
      .prepare(
        "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n2', ?, ?, '2026-11-28T00:00:00.000Z')",
      )
      .bind(other, ACCOUNT)
      .run();
    fake.tunnels.get(tunnel)!.connections = 2;
    fake.tunnels.get(other)!.connections = 2;
    fake.refuse(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${tunnel}/connections`,
      500,
      "Internal error",
    );
    await connectorWatch(env);
    await connectorWatch(env);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]![0].subject).toBe(
      "[Krynodes] A second connector on server-2's tunnel",
    );
    expect(await watched(db)).toEqual({ extra: 0, alerted: 0 });
    expect(errors).toHaveBeenCalledTimes(2);
  });
});

describe("scheduled", () => {
  const run = async (env: Env, at: string) => {
    const pending: Promise<unknown>[] = [];
    await worker.scheduled(
      {
        cron: "7 * * * *",
        scheduledTime: Date.parse(at),
      } as ScheduledController,
      env,
      {
        waitUntil: (promise: Promise<unknown>) => pending.push(promise),
      } as unknown as ExecutionContext,
    );
    await Promise.allSettled(pending);
  };

  it("runs the connector check every hour and the daily jobs only in hour 3 UTC", async () => {
    const { env, fake, tunnel } = await setup();
    mailEnv(env);
    fake.tunnels.get(tunnel)!.connections = 2;
    const urls: string[] = [];
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      urls.push(input instanceof Request ? input.url : String(input));
      return fake.fetch(input, init);
    });
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    await run(env, "2026-11-29T14:07:00Z");
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.every((url) => url.includes("/cfd_tunnel/"))).toBe(true);
    urls.length = 0;
    await run(env, "2026-11-29T03:07:00Z");
    expect(urls.some((url) => url.includes("/tokens/verify"))).toBe(true);
    expect(
      urls.some((url) => !url.startsWith("https://api.cloudflare.com/")),
    ).toBe(true);
    expect(urls.some((url) => url.includes("/connections"))).toBe(true);
  });
});

describe("closing the last address", () => {
  const open = {
    state: "open",
    mode: "everyone",
    pointed: true,
    pending: null,
  };

  it("deletes the tunnel and its row", async () => {
    const { env, db, fake, tunnel, read } = await setup(open);
    fake.tunnels.get(tunnel)!.connections = 1;
    await settle(env, "n1", "close", HOST, true, "Closed", "a1");
    expect(await read()).toBeNull();
    expect(fake.tunnels.get(tunnel)!.deleted).toBe(true);
    expect(
      await db.prepare("SELECT 1 FROM tunnels WHERE node_id = 'n1'").first(),
    ).toBeNull();
  });

  it("keeps the tunnel while another address is there, even one still opening", async () => {
    for (const state of ["open", "opening", "failed"]) {
      const { env, db, fake, tunnel, read } = await setup(open);
      await db
        .prepare(
          "INSERT INTO web_addresses (hostname, node_id, project, state, created_at, updated_at) VALUES ('shop-server-1.example.test', 'n1', 'shop', ?, 'x', 'x')",
        )
        .bind(state)
        .run();
      await settle(env, "n1", "close", HOST, true, "Closed", "a1");
      expect(await read()).toBeNull();
      expect(fake.tunnels.get(tunnel)!.deleted).toBe(false);
      expect(fake.calls.some((call) => call.path.includes("/cfd_tunnel"))).toBe(
        false,
      );
      expect(
        await db
          .prepare("SELECT 1 AS kept FROM tunnels WHERE node_id = 'n1'")
          .first(),
      ).toEqual({ kept: 1 });
    }
  });

  it("drops the row before Cloudflare, so a refused delete leaves a tunnel the next open reuses", async () => {
    const { env, db, fake, tunnel, read, dns } = await setup(open);
    const errors = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    fake.refuse(
      `DELETE /accounts/${ACCOUNT}/cfd_tunnel/${tunnel}`,
      500,
      "Internal error",
    );
    await settle(env, "n1", "close", HOST, true, "Closed", "a1");
    expect(await read()).toBeNull();
    expect(dns()).toHaveLength(0);
    expect(
      await db.prepare("SELECT 1 FROM tunnels WHERE node_id = 'n1'").first(),
    ).toBeNull();
    expect(errors).toHaveBeenCalledTimes(1);
    expect(fake.tunnels.get(tunnel)!.deleted).toBe(false);
    expect(
      await new Cloudflare(fake.token).tunnel(ACCOUNT, "krynodes-n1"),
    ).toBe(tunnel);
  });

  it("leaves Cloudflare alone when an address arrives before the row is dropped", async () => {
    const { env, db, fake, tunnel } = await setup(open);
    const wrapped = env.DB;
    env.DB = {
      prepare: (sql: string) =>
        sql.startsWith("DELETE FROM tunnels")
          ? {
              bind: (...values: unknown[]) => ({
                run: async () => {
                  await wrapped
                    .prepare(
                      "INSERT INTO web_addresses (hostname, node_id, project, state, created_at, updated_at) VALUES ('shop-server-1.example.test', 'n1', 'shop', 'opening', 'x', 'x')",
                    )
                    .run();
                  return wrapped
                    .prepare(sql)
                    .bind(...values)
                    .run();
                },
              }),
            }
          : wrapped.prepare(sql),
      batch: wrapped.batch.bind(wrapped),
    } as unknown as D1Database;
    await settle(env, "n1", "close", HOST, true, "Closed", "a1");
    expect(fake.tunnels.get(tunnel)!.deleted).toBe(false);
    expect(fake.calls.some((call) => call.path.includes("/cfd_tunnel"))).toBe(
      false,
    );
    expect(
      await db
        .prepare("SELECT 1 AS kept FROM tunnels WHERE node_id = 'n1'")
        .first(),
    ).toEqual({ kept: 1 });
  });
});

const REMOTE =
  "The Cloudflare tunnel of server-1 was switched to take its rules from Cloudflare instead of the server. Krynodes never does this; someone holding the Cloudflare token may be routing its web traffic. Revoke the token under My Profile → API Tokens, put a new one in with wrangler secret put CF_API_TOKEN, then close every web address on server-1: closing the last one deletes the tunnel and every connector on it. Opening an address again makes a new tunnel.";

const REMOTE_SUBJECT =
  "[Krynodes] server-1's tunnel takes its rules from Cloudflare";

const remoteAlerted = (db: D1Database, node = "n1") =>
  db
    .prepare("SELECT remote_alerted FROM tunnels WHERE node_id = ?")
    .bind(node)
    .first<{ remote_alerted: number }>()
    .then((row) => row?.remote_alerted);

describe("connectorWatch and remote rules", () => {
  it("a local tunnel sends nothing", async () => {
    const { env, db, fake } = await setup();
    const send = mailEnv(env);
    await connectorWatch(env);
    await connectorWatch(env);
    expect(send).not.toHaveBeenCalled();
    expect(await remoteAlerted(db)).toBe(0);
    expect(fake.calls.filter((call) => call.method === "GET").length).toBe(4);
  });

  it("mails once when the tunnel takes its rules from Cloudflare, and never again", async () => {
    for (const flip of ["config_src", "remote_config"]) {
      const { env, db, fake, tunnel } = await setup();
      const send = mailEnv(env);
      const made = fake.tunnels.get(tunnel)!;
      if (flip === "config_src") made.config_src = "cloudflare";
      else made.remote_config = true;
      await connectorWatch(env);
      expect(send).toHaveBeenCalledTimes(1);
      expect(send.mock.calls[0]![0]).toMatchObject({
        to: "owner@example.test",
        subject: REMOTE_SUBJECT,
        text: expect.stringContaining(REMOTE),
      });
      expect(await remoteAlerted(db)).toBe(1);
      await connectorWatch(env);
      expect(send).toHaveBeenCalledTimes(1);
      made.config_src = "local";
      made.remote_config = false;
      await connectorWatch(env);
      expect(await remoteAlerted(db)).toBe(1);
      made.config_src = "cloudflare";
      await connectorWatch(env);
      expect(send).toHaveBeenCalledTimes(1);
    }
  });

  it("runs apart from the connector alert", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    const errors = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    const made = fake.tunnels.get(tunnel)!;
    made.config_src = "cloudflare";
    made.connections = 2;
    await connectorWatch(env);
    expect(send.mock.calls.map((call) => call[0].subject)).toEqual([
      REMOTE_SUBJECT,
    ]);
    await connectorWatch(env);
    expect(send.mock.calls.map((call) => call[0].subject)).toEqual([
      REMOTE_SUBJECT,
      "[Krynodes] A second connector on server-1's tunnel",
    ]);
    expect(await watched(db)).toEqual({ extra: 2, alerted: 1 });

    const other = await setup();
    const otherSend = mailEnv(other.env);
    other.fake.tunnels.get(other.tunnel)!.remote_config = true;
    other.fake.refuse(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${other.tunnel}/connections`,
      500,
      "Internal error",
    );
    await connectorWatch(other.env);
    expect(otherSend).toHaveBeenCalledTimes(1);
    expect(await remoteAlerted(other.db)).toBe(1);
    expect(errors).toHaveBeenCalledTimes(1);
  });

  it("a mail that fails does not stop the connector check, and is tried again", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    const errors = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    send.mockRejectedValueOnce(new Error("mail is down"));
    const made = fake.tunnels.get(tunnel)!;
    made.config_src = "cloudflare";
    made.connections = 2;
    await connectorWatch(env);
    expect(await remoteAlerted(db)).toBe(0);
    expect(await watched(db)).toEqual({ extra: 1, alerted: 0 });
    expect(errors).toHaveBeenCalledTimes(1);
    await connectorWatch(env);
    expect(await remoteAlerted(db)).toBe(1);
    expect(send).toHaveBeenCalledTimes(3);
  });

  it("an error on one tunnel does not stop the others", async () => {
    const { env, db, fake, tunnel } = await setup();
    const send = mailEnv(env);
    const errors = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);
    await addNode(db, "n2", "server-2");
    const other = await new Cloudflare(fake.token).tunnel(
      ACCOUNT,
      "krynodes-n2",
    );
    await db
      .prepare(
        "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES ('n2', ?, ?, '2026-11-28T00:00:00.000Z')",
      )
      .bind(other, ACCOUNT)
      .run();
    fake.tunnels.get(tunnel)!.config_src = "cloudflare";
    fake.tunnels.get(other)!.config_src = "cloudflare";
    fake.refuse(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${tunnel}`,
      500,
      "Internal error",
    );
    await connectorWatch(env);
    expect(send.mock.calls.map((call) => call[0].subject)).toEqual([
      "[Krynodes] server-2's tunnel takes its rules from Cloudflare",
    ]);
    expect(await remoteAlerted(db)).toBe(0);
    expect(await remoteAlerted(db, "n2")).toBe(1);
    expect(errors).toHaveBeenCalledTimes(1);
  });
});
