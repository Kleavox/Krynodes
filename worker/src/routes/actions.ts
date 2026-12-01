import {
  COMMAND_ACTIONS,
  COMMAND_KINDS,
  isProtected,
  isValidTarget,
  networkArgsValid,
  signedCommandSchema,
  STACK_ACTIONS,
  stackArgsValid,
  type StackKind,
  webArgsValid,
} from "@krynodes/protocol";
import { z } from "zod";

import type { Env, KrynodesApp } from "../env";
import { announce, sendCommand } from "../fleet/client";
import { MOVE_SILENT_MS, type Prepared, runningMoves } from "../fleet/moves";
import { fromB64url } from "../lib/b64url";
import { type Pending, teamOf } from "../web/addresses";
import {
  invalidRequest,
  isMember,
  isUnique,
  networkMember,
  readJson,
} from "./shared";

const NO_ANSWER_MS = 30 * 60_000;
const MAX_LIMIT = 50;
const OUTPUT_KEPT_MS = 24 * 60 * 60_000;

export const actionSchema = z
  .strictObject({
    nodeId: z.string().min(1).max(64),
    id: z.string().min(1).max(64),
    kind: z.enum(COMMAND_KINDS),
    name: z.string().min(1).max(128),
    action: z.string().min(1).max(64),
    title: z.string().min(1).max(200),
    signed: z.string().min(1).max(262144),
  })
  .refine((value) => COMMAND_ACTIONS[value.kind].includes(value.action));

export type Action = z.infer<typeof actionSchema>;

const isStackKind = (kind: string): kind is StackKind =>
  Object.hasOwn(STACK_ACTIONS, kind);

export function signedCommandOf(
  action: Action,
): Record<string, unknown> | null {
  try {
    const signed = signedCommandSchema.parse(JSON.parse(action.signed));
    const command = JSON.parse(
      new TextDecoder().decode(fromB64url(signed.command)),
    ) as Record<string, unknown>;
    return command.kind === action.kind &&
      command.action === action.action &&
      command.id === action.id &&
      command.nodeId === action.nodeId
      ? command
      : null;
  } catch {
    return null;
  }
}

function networkCommandHolds(action: Action): boolean {
  const command = signedCommandOf(action);
  return (
    command !== null && networkArgsValid(action.action, command.args ?? {})
  );
}

interface Listed {
  stacks: { project: string }[];
  removed: { project: string }[];
}

async function stackRefusal(
  db: D1Database,
  action: Action,
  kind: StackKind,
  server: string,
): Promise<string | null> {
  const { name } = action;
  const command = signedCommandOf(action);
  if (!command || command.name !== name) {
    return `The signed command does not match this request for ${server}.`;
  }
  if (!isValidTarget(kind, name)) {
    return `${server} has no ${kind} that could be named ${name}.`;
  }
  const args = "args" in command ? command.args : {};
  if (!stackArgsValid(kind, action.action, args)) {
    return `${server} would refuse the settings sent with this ${kind} ${action.action}.`;
  }
  if ((kind === "container" || kind === "unit") && isProtected(kind, name)) {
    return `${name} is protected on ${server}.`;
  }
  if (kind !== "stack") return null;
  if (action.action === "remove" || action.action === "purge") {
    const address = await db
      .prepare(
        "SELECT hostname FROM web_addresses WHERE node_id = ? AND project = ? ORDER BY hostname LIMIT 1",
      )
      .bind(action.nodeId, name)
      .first<{ hostname: string }>();
    if (address) return `Close the web address ${address.hostname} first.`;
  }
  const stored = await db
    .prepare("SELECT body FROM node_inventory WHERE node_id = ?")
    .bind(action.nodeId)
    .first<{ body: string }>();
  if (!stored) return `${server} has not reported its Docker inventory yet.`;
  const listed = JSON.parse(stored.body) as Listed;
  const runs = listed.stacks.some((stack) => stack.project === name);
  if (action.action === "create") {
    if (runs) return `A stack named ${name} already runs on ${server}.`;
    if (listed.removed.some((stack) => stack.project === name)) {
      return `A stack named ${name} waits in Removed on ${server}.`;
    }
    return null;
  }
  if (action.action === "restore" || action.action === "purge") return null;
  return runs ? null : `${server} has no stack named ${name}.`;
}

const UNLOCKED = ["measure", "logs", "read", "cancel"];

export async function moveLock(
  db: D1Database,
  action: Pick<Action, "nodeId" | "kind" | "name" | "action">,
): Promise<string | null> {
  for (const move of await runningMoves(db, action.nodeId)) {
    const { containers, hostnames } = JSON.parse(move.prepared) as Prepared;
    if (
      (action.kind === "stack" &&
        action.name === move.project &&
        !UNLOCKED.includes(action.action)) ||
      (action.kind === "container" && containers.includes(action.name)) ||
      (action.kind === "web" && hostnames.includes(action.name)) ||
      action.kind === "agent" ||
      action.kind === "host"
    ) {
      return `${move.project} is moving from ${move.source} to ${move.target}; wait for the move to finish.`;
    }
  }
  return null;
}

export async function webBusy(
  db: D1Database,
  hostname: string,
  now = Date.now(),
): Promise<string | null> {
  const running = await db
    .prepare(
      "SELECT 1 FROM actions WHERE kind = 'web' AND name = ? AND status IN ('sent', 'running') AND created_at > ?",
    )
    .bind(hostname, new Date(now - NO_ANSWER_MS).toISOString())
    .first();
  return running ? `Wait for the last change to ${hostname} to finish.` : null;
}

async function webRefusal(
  env: Env,
  action: Action,
  server: string,
): Promise<string | null> {
  const db = env.DB;
  const command = signedCommandOf(action);
  if (!command || command.name !== action.name) {
    return `The signed command does not match this request for ${server}.`;
  }
  const args = command.args ?? {};
  if (!webArgsValid(action.action, args)) {
    return `${server} would refuse the settings sent for ${action.name}.`;
  }
  const row = await db
    .prepare(
      "SELECT w.project, w.pending, t.tunnel_id, t.account FROM web_addresses w LEFT JOIN tunnels t ON t.node_id = w.node_id WHERE w.hostname = ? AND w.node_id = ?",
    )
    .bind(action.name, action.nodeId)
    .first<{
      project: string;
      pending: string | null;
      tunnel_id: string | null;
      account: string | null;
    }>();
  if (!row) return `${server} has no web address ${action.name}.`;
  const busy = await webBusy(db, action.name);
  if (busy) return busy;
  if (action.action !== "open") return null;
  if (!row.pending) return `Save ${action.name} again before opening it.`;
  const pending = JSON.parse(row.pending) as Pending;
  const sent = args as Record<string, string>;
  if (
    sent.project !== row.project ||
    sent.service !== pending.service ||
    sent.port !== String(pending.port) ||
    sent.mode !== pending.mode ||
    sent.tunnel !== row.tunnel_id ||
    sent.account !== row.account ||
    (sent.mode === "allow" && sent.team !== teamOf(env))
  ) {
    return `The signed command does not match the saved settings for ${action.name}.`;
  }
  const stamped = await db
    .prepare(
      "UPDATE web_addresses SET pending = ?1 WHERE hostname = ?2 AND node_id = ?3 AND pending = ?4",
    )
    .bind(
      JSON.stringify({ ...pending, action: action.id }),
      action.name,
      action.nodeId,
      row.pending,
    )
    .run();
  return stamped.meta.changes
    ? null
    : `Wait for the last change to ${action.name} to finish.`;
}

export async function clearOldOutput(db: D1Database, now = Date.now()) {
  await db
    .prepare(
      "UPDATE actions SET output = NULL WHERE output IS NOT NULL AND created_at < ?",
    )
    .bind(new Date(now - OUTPUT_KEPT_MS).toISOString())
    .run();
}

interface ActionRow {
  id: string;
  node_id: string;
  kind: string;
  name: string;
  action: string;
  title: string;
  status: string;
  message: string | null;
  output: string | null;
  created_at: string;
  finished_at: string | null;
  node_name: string;
}

const moving = (row: ActionRow) =>
  row.kind === "stack" && (row.action === "move" || row.action === "receive");

const present = (row: ActionRow, now = Date.now()) => {
  const silent =
    (row.status === "sent" || row.status === "running") &&
    now - Date.parse(row.created_at) >
      (moving(row) ? MOVE_SILENT_MS : NO_ANSWER_MS);
  return {
    id: row.id,
    nodeId: row.node_id,
    kind: row.kind,
    name: row.name,
    action: row.action,
    title: row.title,
    status: silent ? "failed" : row.status,
    message: silent ? `No answer from ${row.node_name}.` : row.message,
    createdAt: row.created_at,
    finishedAt: row.finished_at,
  };
};

const withOutput = (row: ActionRow, now = Date.now()) => ({
  ...present(row, now),
  output: now - Date.parse(row.created_at) > OUTPUT_KEPT_MS ? null : row.output,
});

const SELECT =
  "SELECT a.*, n.name AS node_name FROM actions a JOIN nodes n ON n.id = a.node_id";

export function registerActionRoutes(app: KrynodesApp): void {
  app.post("/api/actions", async (context) => {
    const body = actionSchema.safeParse(await readJson(context));
    if (
      !body.success ||
      (body.data.kind === "network" && !networkCommandHolds(body.data))
    ) {
      return invalidRequest(context);
    }
    const { nodeId, id, kind, name, action, title, signed } = body.data;
    const db = context.env.DB;
    const node = await db
      .prepare("SELECT name FROM nodes WHERE id = ?")
      .bind(nodeId)
      .first<{ name: string }>();
    if (!node) {
      return context.json(
        { code: "NOT_FOUND", message: "The server was not found." },
        404,
      );
    }
    if (kind === "stack" && (action === "move" || action === "receive")) {
      return context.json(
        { code: "REFUSED", message: "Start a move from the Move dialog." },
        400,
      );
    }
    const locked = await moveLock(db, body.data);
    if (locked) return context.json({ code: "MOVING", message: locked }, 409);
    const refusal = isStackKind(kind)
      ? await stackRefusal(db, body.data, kind, node.name)
      : kind === "web"
        ? await webRefusal(context.env, body.data, node.name)
        : null;
    if (refusal) {
      return context.json({ code: "REFUSED", message: refusal }, 400);
    }
    if (
      kind === "agent" &&
      action === "remove" &&
      (await isMember(db, nodeId))
    ) {
      return networkMember(context, node.name);
    }
    if (kind === "network" && action === "prepare") {
      const request = await db
        .prepare("SELECT ready, reason FROM network_members WHERE node_id = ?")
        .bind(nodeId)
        .first<{ ready: number; reason: string | null }>();
      if (request?.ready !== 1) {
        return context.json(
          {
            code: "NOT_READY",
            message: request?.reason
              ? `${node.name} cannot join: ${request.reason}`
              : `${node.name} has not reported whether it can join yet.`,
          },
          409,
        );
      }
    }
    try {
      await db
        .prepare(
          "INSERT INTO actions (id, node_id, kind, name, action, title, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'sent', ?7)",
        )
        .bind(id, nodeId, kind, name, action, title, new Date().toISOString())
        .run();
    } catch (error) {
      if (!isUnique(error)) throw error;
      return context.json(
        { code: "ACTION_EXISTS", message: "This action was already sent." },
        409,
      );
    }
    let sent = false;
    try {
      sent = await sendCommand(context.env, nodeId, {
        type: "command",
        id,
        kind,
        name,
        action,
        signed,
      });
    } finally {
      if (!sent)
        await db.prepare("DELETE FROM actions WHERE id = ?").bind(id).run();
    }
    if (!sent) {
      return context.json(
        { code: "OFFLINE", message: `${node.name} is offline.` },
        409,
      );
    }
    await announce(context.env, ["fleet"]);
    const row = await db
      .prepare(`${SELECT} WHERE a.id = ?`)
      .bind(id)
      .first<ActionRow>();
    return context.json(withOutput(row!), 201);
  });

  app.get("/api/actions/:id", async (context) => {
    const row = await context.env.DB.prepare(`${SELECT} WHERE a.id = ?`)
      .bind(context.req.param("id"))
      .first<ActionRow>();
    if (!row) {
      return context.json(
        { code: "NOT_FOUND", message: "The action was not found." },
        404,
      );
    }
    return context.json(withOutput(row));
  });

  app.get("/api/actions", async (context) => {
    const node = context.req.query("node");
    const asked = Number(context.req.query("limit"));
    const limit =
      Number.isInteger(asked) && asked >= 1
        ? Math.min(asked, MAX_LIMIT)
        : MAX_LIMIT;
    const rows = await context.env.DB.prepare(
      `${SELECT} WHERE (?1 IS NULL OR a.node_id = ?1) ORDER BY a.created_at DESC, a.rowid DESC LIMIT ?2`,
    )
      .bind(node ?? null, limit)
      .all<ActionRow>();
    const now = Date.now();
    return context.json(rows.results.map((row) => present(row, now)));
  });
}
