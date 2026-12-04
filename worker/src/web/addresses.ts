import type { WebMode } from "@krynodes/protocol";

import type { Env } from "../env";
import { sha256 } from "../lib/crypto";
import {
  mailReady,
  sendConnectorEmail,
  sendRemoteConfigEmail,
  sendTokenEmail,
} from "../lib/mail";
import { Cloudflare } from "./cloudflare";

const NOTICE_MS = 30 * 24 * 60 * 60_000;

export interface Pending {
  service: string;
  port: number;
  mode: WebMode;
  action?: string;
}

export const zoneOf = (env: Env): string | null =>
  env.CF_ZONE?.trim().toLowerCase() || null;

export const isSetUp = (env: Env): boolean =>
  Boolean(env.CF_API_TOKEN && zoneOf(env));

export const reason = (error: unknown): string =>
  (error instanceof Error ? error.message : String(error)).replace(/\.+$/u, "");

export class Refused extends Error {}

export const viaCloudflare = <T>(work: Promise<T>): Promise<T> =>
  work.catch((error: unknown) => {
    throw new Refused(reason(error));
  });

export async function connect(env: Env) {
  const zone = zoneOf(env);
  if (!env.CF_API_TOKEN || !zone) {
    throw new Error("the Cloudflare token is not set");
  }
  const cf = new Cloudflare(env.CF_API_TOKEN);
  const found = await cf.zone(zone);
  return { cf, zoneId: found.id, account: found.account };
}

interface Row {
  state: string;
  pending: string | null;
  server: string;
  tunnel_id: string | null;
}

export async function settle(
  env: Env,
  nodeId: string,
  action: string,
  hostname: string,
  ok: boolean,
  message: string,
  id: string,
): Promise<void> {
  const db = env.DB;
  const row = await db
    .prepare(
      "SELECT w.state, w.pending, n.name AS server, t.tunnel_id FROM web_addresses w JOIN nodes n ON n.id = w.node_id LEFT JOIN tunnels t ON t.node_id = w.node_id WHERE w.hostname = ? AND w.node_id = ?",
    )
    .bind(hostname, nodeId)
    .first<Row>();
  if (!row) return;
  const now = new Date().toISOString();
  const refused = (error: unknown, again: string) =>
    `${hostname} is set on ${row.server}, but Cloudflare refused: ${reason(error)}. ${again}`;
  const update = (set: string, ...values: unknown[]) =>
    db
      .prepare(
        `UPDATE web_addresses SET ${set}, updated_at = ? WHERE hostname = ?`,
      )
      .bind(...values, now, hostname)
      .run();
  const remove = () =>
    db
      .prepare("DELETE FROM web_addresses WHERE hostname = ?")
      .bind(hostname)
      .run();
  const failedState =
    "state = CASE state WHEN 'opening' THEN 'failed' ELSE state END";

  if (action === "close") {
    if (!ok) {
      await update("message = ?", message);
      return;
    }
    try {
      const { cf, zoneId, account } = await connect(env);
      await cf.unpoint(zoneId, hostname);
      await cf.unguard(account, hostname);
    } catch (error) {
      await update(
        `${failedState}, message = ?`,
        refused(error, "Close it again."),
      );
      return;
    }
    await remove();
    await dropTunnel(env, nodeId);
    return;
  }

  if (action !== "open") return;
  const applied: Pending | null = row.pending
    ? (JSON.parse(row.pending) as Pending)
    : null;
  if (applied?.action !== id) {
    await update(
      "message = ?",
      `${hostname} changed again before ${row.server} answered; save it again.`,
    );
    return;
  }
  if (!ok) {
    if (row.state !== "opening") {
      await update("pending = NULL, message = ?", message);
      return;
    }
    try {
      const { cf, account } = await connect(env);
      await cf.unguard(account, hostname);
    } catch {
      await update("state = 'failed', pending = NULL, message = ?", message);
      return;
    }
    await remove();
    return;
  }

  const set = "service = ?, port = ?, mode = ?, pending = NULL";
  const values = [applied.service, applied.port, applied.mode];
  const pointed = await (async () => {
    const connected = await connect(env);
    if (!row.tunnel_id) throw new Error(`${row.server} has no tunnel`);
    await connected.cf.point(connected.zoneId, hostname, row.tunnel_id);
    return connected;
  })().catch((error: unknown) => ({ error }));
  if ("error" in pointed) {
    await update(
      `${set}, ${failedState}, message = ?`,
      ...values,
      refused(pointed.error, "Save it again."),
    );
    return;
  }
  await update(`${set}, state = 'open', message = NULL`, ...values);
  if (applied.mode !== "everyone") return;
  try {
    await pointed.cf.unguard(pointed.account, hostname);
  } catch (error) {
    await update("message = ?", refused(error, "Save it again."));
  }
}

export async function tunnelFor(
  db: D1Database,
  cf: Cloudflare,
  nodeId: string,
  account: string,
) {
  const read = () =>
    db
      .prepare("SELECT tunnel_id, account FROM tunnels WHERE node_id = ?")
      .bind(nodeId)
      .first<{ tunnel_id: string; account: string }>();
  const stored = await read();
  if (stored) {
    if (await viaCloudflare(cf.ours(stored.account, stored.tunnel_id))) {
      return stored;
    }
    await db
      .prepare("DELETE FROM tunnels WHERE node_id = ? AND tunnel_id = ?")
      .bind(nodeId, stored.tunnel_id)
      .run();
  }
  const made = await viaCloudflare(cf.tunnel(account, `krynodes-${nodeId}`));
  await db
    .prepare(
      "INSERT INTO tunnels (node_id, tunnel_id, account, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO NOTHING",
    )
    .bind(nodeId, made, account, new Date().toISOString())
    .run();
  const kept = (await read())!;
  if (kept.tunnel_id !== made) {
    await viaCloudflare(cf.deleteTunnel(account, made));
  }
  return kept;
}

export async function dropTunnel(env: Env, nodeId: string): Promise<void> {
  const db = env.DB;
  const tunnel = await db
    .prepare("SELECT tunnel_id, account FROM tunnels WHERE node_id = ?")
    .bind(nodeId)
    .first<{ tunnel_id: string; account: string }>();
  if (!tunnel) return;
  const dropped = await db
    .prepare(
      "DELETE FROM tunnels WHERE node_id = ?1 AND tunnel_id = ?2 AND NOT EXISTS (SELECT 1 FROM web_addresses WHERE node_id = ?1)",
    )
    .bind(nodeId, tunnel.tunnel_id)
    .run();
  if (dropped.meta.changes !== 1) return;
  try {
    const { cf } = await connect(env);
    await cf.deleteTunnel(tunnel.account, tunnel.tunnel_id);
  } catch (error) {
    console.error("[kry web] delete the tunnel", nodeId, reason(error));
  }
}

export async function cleanNode(env: Env, nodeId: string): Promise<void> {
  const db = env.DB;
  const { results } = await db
    .prepare("SELECT hostname FROM web_addresses WHERE node_id = ?")
    .bind(nodeId)
    .all<{ hostname: string }>();
  const tunnel = await db
    .prepare("SELECT tunnel_id, account FROM tunnels WHERE node_id = ?")
    .bind(nodeId)
    .first<{ tunnel_id: string; account: string }>();
  if (results.length === 0 && !tunnel) return;
  const { cf, zoneId, account } = await connect(env);
  for (const { hostname } of results) await cf.unpoint(zoneId, hostname);
  if (tunnel) await cf.deleteTunnel(tunnel.account, tunnel.tunnel_id);
  for (const { hostname } of results) await cf.unguard(account, hostname);
  await db.batch([
    db.prepare("DELETE FROM web_addresses WHERE node_id = ?").bind(nodeId),
    db.prepare("DELETE FROM tunnels WHERE node_id = ?").bind(nodeId),
  ]);
}

const setting = (db: D1Database, key: string, value: string) =>
  db
    .prepare(
      "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(key, value)
    .run();

const readSetting = async (db: D1Database, key: string) =>
  (
    await db
      .prepare("SELECT value FROM settings WHERE key = ?")
      .bind(key)
      .first<{ value: string }>()
  )?.value ?? null;

export async function tokenNotice(env: Env, now = Date.now()): Promise<void> {
  if (!env.CF_API_TOKEN) return;
  const db = env.DB;
  const cf = new Cloudflare(env.CF_API_TOKEN);
  const zone = zoneOf(env);
  const account = zone
    ? await cf.zone(zone).then(
        (found) => found.account,
        () => undefined,
      )
    : undefined;
  const expires = await cf.expires(account);
  await setting(db, "cloudflare_token_key", await sha256(env.CF_API_TOKEN));
  if (!expires) {
    await db
      .prepare("DELETE FROM settings WHERE key = 'cloudflare_token_expires'")
      .run();
    return;
  }
  await setting(db, "cloudflare_token_expires", expires);
  if (Date.parse(expires) - now > NOTICE_MS) return;
  if ((await readSetting(db, "cloudflare_token_mailed")) === expires) return;
  await sendTokenEmail(env, expires);
  if (mailReady(env)) await setting(db, "cloudflare_token_mailed", expires);
}

export async function tokenExpiry(env: Env): Promise<string | null> {
  const db = env.DB;
  if (
    isSetUp(env) &&
    env.CF_API_TOKEN &&
    (await readSetting(db, "cloudflare_token_key")) !==
      (await sha256(env.CF_API_TOKEN))
  ) {
    await tokenNotice(env).catch((error: unknown) =>
      console.error("[kry web] read the token's date", reason(error)),
    );
  }
  return readSetting(db, "cloudflare_token_expires");
}

interface Watched {
  tunnel_id: string;
  account: string;
  extra: number;
  alerted: number;
  remote_alerted: number;
  server: string;
}

export async function connectorWatch(env: Env): Promise<void> {
  if (!isSetUp(env) || !env.CF_API_TOKEN) return;
  const db = env.DB;
  const cf = new Cloudflare(env.CF_API_TOKEN);
  const { results } = await db
    .prepare(
      "SELECT t.tunnel_id, t.account, t.extra, t.alerted, t.remote_alerted, n.name AS server FROM tunnels t JOIN nodes n ON n.id = t.node_id ORDER BY n.name",
    )
    .all<Watched>();
  const logged = (what: string, server: string, error: unknown) =>
    console.error(`[kry web] ${what}`, server, reason(error));
  for (const row of results) {
    let seen: { remote: boolean } | null;
    try {
      seen = await cf.seen(row.account, row.tunnel_id);
    } catch (error) {
      logged("tunnel check", row.server, error);
      continue;
    }
    if (seen?.remote && !row.remote_alerted) {
      try {
        await sendRemoteConfigEmail(env, row.server);
        if (mailReady(env)) {
          await db
            .prepare(
              "UPDATE tunnels SET remote_alerted = 1 WHERE tunnel_id = ?",
            )
            .bind(row.tunnel_id)
            .run();
        }
      } catch (error) {
        logged("remote config check", row.server, error);
      }
    }
    try {
      const count = seen ? await cf.attached(row.account, row.tunnel_id) : 0;
      let extra = 0;
      let alerted = 0;
      if (count > 1) {
        extra = Math.min(row.extra + 1, 2);
        alerted = row.alerted;
        if (extra === 2 && !alerted) {
          await sendConnectorEmail(env, row.server, count);
          if (mailReady(env)) alerted = 1;
        }
      }
      if (extra === row.extra && alerted === row.alerted) continue;
      await db
        .prepare(
          "UPDATE tunnels SET extra = ?, alerted = ? WHERE tunnel_id = ?",
        )
        .bind(extra, alerted, row.tunnel_id)
        .run();
    } catch (error) {
      logged("connector check", row.server, error);
    }
  }
}

export function teamOf(env: Env): string | null {
  const domain = env.ACCESS_TEAM_DOMAIN?.trim();
  if (!domain || !env.ACCESS_AUD) return null;
  try {
    const host = new URL(domain.includes("://") ? domain : `https://${domain}`)
      .hostname;
    return host.split(".")[0] || null;
  } catch {
    return null;
  }
}
