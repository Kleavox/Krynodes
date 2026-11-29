import {
  seal,
  WEB_MODES,
  webArgsValid,
  webEmails,
  webHostname,
} from "@krynodes/protocol";
import { z } from "zod";

import type { KrynodesApp } from "../env";
import {
  connect,
  isSetUp,
  type Pending,
  readSetting,
  reason,
  teamOf,
  zoneOf,
} from "../web/addresses";
import type { Cloudflare } from "../web/cloudflare";
import { webBusy } from "./actions";
import { agentOrigin, invalidRequest, readJson } from "./shared";

const prepareSchema = z
  .strictObject({
    nodeId: z.string().min(1).max(64),
    project: z.string().min(1).max(128),
    service: z.string().min(1).max(128),
    port: z.number().int().min(1).max(65535),
    mode: z.enum(WEB_MODES),
    name: z.string().min(1).max(63),
    emails: z.string().min(1).max(4096).optional(),
  })
  .refine((body) => (body.mode === "allow") === (body.emails !== undefined));

class Refused extends Error {}

const viaCloudflare = <T>(work: Promise<T>): Promise<T> =>
  work.catch((error: unknown) => {
    throw new Refused(reason(error));
  });

interface Address {
  hostname: string;
  node_id: string;
  project: string;
  service: string | null;
  port: number | null;
  mode: string | null;
  state: string;
  message: string | null;
}

interface Listed {
  stacks: { project: string; own: boolean; services: { service: string }[] }[];
}

async function tunnelFor(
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

export function registerWebRoutes(app: KrynodesApp): void {
  app.get("/api/web", async (context) => {
    const env = context.env;
    const { results } = await env.DB.prepare(
      "SELECT hostname, node_id, project, service, port, mode, state, message FROM web_addresses ORDER BY hostname",
    ).all<Address>();
    return context.json({
      setUp: isSetUp(env),
      zone: zoneOf(env),
      allow: teamOf(env) !== null,
      expiresOn: await readSetting(env.DB, "cloudflare_token_expires"),
      addresses: results.map((row) => ({
        hostname: row.hostname,
        nodeId: row.node_id,
        project: row.project,
        service: row.service,
        port: row.port,
        mode: row.mode,
        state: row.state,
        message: row.message,
      })),
    });
  });

  app.post("/api/web/addresses", async (context) => {
    const body = prepareSchema.safeParse(await readJson(context));
    if (!body.success) return invalidRequest(context);
    const { nodeId, project, service, port, mode, name, emails } = body.data;
    const env = context.env;
    const db = env.DB;
    const refuse = (
      status: 400 | 404 | 409 | 502,
      code: string,
      message: string,
    ) => context.json({ code, message }, status);
    if (!isSetUp(env)) {
      return refuse(409, "NOT_SET_UP", "Set the Cloudflare token first.");
    }
    const team = teamOf(env);
    if (mode === "allow" && !team) {
      return refuse(
        409,
        "NOT_SET_UP",
        "Put the dashboard behind Cloudflare Access first.",
      );
    }
    const listed = emails === undefined ? null : webEmails(emails);
    if (mode === "allow" && !listed) return invalidRequest(context);

    const node = await db
      .prepare("SELECT name, kind, seal_key FROM nodes WHERE id = ?")
      .bind(nodeId)
      .first<{ name: string; kind: string; seal_key: string | null }>();
    if (!node) {
      return refuse(404, "NOT_FOUND", "The server was not found.");
    }
    if (node.kind !== "server" || !node.seal_key) {
      return refuse(
        400,
        "REFUSED",
        `${node.name} cannot open web addresses yet.`,
      );
    }
    const sealKey = node.seal_key;

    const stored = await db
      .prepare("SELECT body FROM node_inventory WHERE node_id = ?")
      .bind(nodeId)
      .first<{ body: string }>();
    const stack = stored
      ? (JSON.parse(stored.body) as Listed).stacks.find(
          (one) => one.project === project && one.own,
        )
      : undefined;
    if (!stack) {
      return refuse(
        400,
        "REFUSED",
        `${node.name} has no stack named ${project} that Krynodes runs.`,
      );
    }
    if (!stack.services.some((one) => one.service === service)) {
      return refuse(
        400,
        "REFUSED",
        `${project} on ${node.name} has no service named ${service}.`,
      );
    }

    const hostname = webHostname(name, node.name, zoneOf(env)!);
    const own = [env.PUBLIC_ORIGIN, agentOrigin(env)].map(
      (origin) => new URL(origin).hostname,
    );
    if (!hostname || hostname.length > 128 || own.includes(hostname)) {
      return refuse(
        400,
        "REFUSED",
        `${name} cannot be a web address on ${node.name}; pick another name.`,
      );
    }

    const holder = await db
      .prepare(
        "SELECT w.node_id, w.project, n.name FROM web_addresses w JOIN nodes n ON n.id = w.node_id WHERE w.hostname = ?",
      )
      .bind(hostname)
      .first<{ node_id: string; project: string; name: string }>();
    if (holder && (holder.node_id !== nodeId || holder.project !== project)) {
      return refuse(
        409,
        "NAME_TAKEN",
        `${hostname} is used by ${holder.project} on ${holder.name}.`,
      );
    }
    const busy = await webBusy(db, hostname);
    if (busy) return refuse(409, "BUSY", busy);

    try {
      const { cf, zoneId, account } = await viaCloudflare(connect(env));
      if (await viaCloudflare(cf.taken(zoneId, hostname))) {
        return refuse(
          409,
          "TAKEN",
          `${hostname} already exists in DNS; pick another name.`,
        );
      }
      const tunnel = await tunnelFor(db, cf, nodeId, account);
      const credentials = await seal(
        sealKey,
        await viaCloudflare(cf.credentials(tunnel.account, tunnel.tunnel_id)),
      );
      const args: Record<string, string> = {
        project,
        service,
        port: String(port),
        tunnel: tunnel.tunnel_id,
        account: tunnel.account,
        credentials,
        mode,
      };
      if (mode === "allow") {
        args.team = team!;
        args.emails = listed!.join(",");
      }
      const unsigned =
        mode === "allow" ? { ...args, aud: "0".repeat(64) } : args;
      if (!webArgsValid("open", unsigned)) {
        return refuse(
          400,
          "REFUSED",
          `${node.name} would refuse the settings for ${hostname}.`,
        );
      }
      if (mode === "allow") {
        args.aud = await viaCloudflare(
          cf.guard(account, hostname, env.ACCESS_AUD!),
        );
        if (!webArgsValid("open", args)) {
          throw new Refused("it returned an Access tag Krynodes cannot use");
        }
      }
      const now = new Date().toISOString();
      const pending: Pending = { service, port, mode };
      const written = await db
        .prepare(
          "INSERT INTO web_addresses (hostname, node_id, project, state, pending, created_at, updated_at) SELECT ?1, ?2, ?3, 'opening', ?4, ?5, ?5 WHERE EXISTS (SELECT 1 FROM nodes WHERE id = ?2 AND name = ?6) ON CONFLICT (hostname) DO UPDATE SET pending = excluded.pending, updated_at = excluded.updated_at WHERE web_addresses.node_id = excluded.node_id AND web_addresses.project = excluded.project",
        )
        .bind(
          hostname,
          nodeId,
          project,
          JSON.stringify(pending),
          now,
          node.name,
        )
        .run();
      if (written.meta.changes) return context.json({ hostname, args });
      const winner = await db
        .prepare(
          "SELECT w.project, w.mode, w.pending, n.name FROM web_addresses w JOIN nodes n ON n.id = w.node_id WHERE w.hostname = ?",
        )
        .bind(hostname)
        .first<{
          project: string;
          mode: string | null;
          pending: string | null;
          name: string;
        }>();
      const allows =
        winner?.mode === "allow" ||
        (winner?.pending
          ? (JSON.parse(winner.pending) as Pending).mode === "allow"
          : false);
      if (mode === "allow" && !allows) {
        await viaCloudflare(cf.unguard(account, hostname));
      }
      const current = await db
        .prepare("SELECT name FROM nodes WHERE id = ?")
        .bind(nodeId)
        .first<{ name: string }>();
      if (current?.name !== node.name) {
        return refuse(
          409,
          "RENAMED",
          `${node.name} was renamed; open the address again.`,
        );
      }
      return refuse(
        409,
        "NAME_TAKEN",
        winner
          ? `${hostname} is used by ${winner.project} on ${winner.name}.`
          : `${hostname} is used by another stack.`,
      );
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      return refuse(502, "CLOUDFLARE", `Cloudflare refused: ${error.message}.`);
    }
  });
}
