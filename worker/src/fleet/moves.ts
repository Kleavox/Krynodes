import type { Env } from "../env";
import { publishDocument } from "../routes/network";
import { connect, dropTunnel, reason } from "../web/addresses";
import { announce, pushChecks } from "./client";

export const MOVE_SILENT_MS = 24 * 60 * 60_000;

export interface Prepared {
  receive: Record<string, string>;
  move: Record<string, string>;
  containers: string[];
  hostnames: string[];
}

interface MoveRow {
  project: string;
  source_id: string;
  target_id: string;
  prepared: string;
  document: string | null;
  state: string;
  source: string;
  target: string;
}

export const runningMoves = (
  db: D1Database,
  nodeId: string,
  now = Date.now(),
) =>
  db
    .prepare(
      "SELECT m.id, m.project, m.prepared, s.name AS source, t.name AS target FROM moves m JOIN nodes s ON s.id = m.source_id JOIN nodes t ON t.id = m.target_id WHERE m.state = 'running' AND m.started_at > ?2 AND (m.source_id = ?1 OR m.target_id = ?1)",
    )
    .bind(nodeId, new Date(now - MOVE_SILENT_MS).toISOString())
    .all<{
      id: string;
      project: string;
      prepared: string;
      source: string;
      target: string;
    }>()
    .then((rows) => rows.results);

const NOTE =
  "CASE WHEN note IS NULL THEN ?2 WHEN instr(note, ?2) > 0 THEN note ELSE note || ' ' || ?2 END";

const addNote = (db: D1Database, moveId: string, note: string) =>
  db
    .prepare(`UPDATE moves SET note = ${NOTE} WHERE id = ?1`)
    .bind(moveId, note)
    .run();

async function settleMove(env: Env, moveId: string): Promise<void> {
  const row = await env.DB.prepare(
    "UPDATE moves SET state = CASE WHEN target_ok = 1 THEN 'done' ELSE 'failed' END, finished_at = COALESCE(finished_at, ?2) WHERE id = ?1 AND target_ok IS NOT NULL AND source_ok IS NOT NULL RETURNING target_ok, source_ok, source_id",
  )
    .bind(moveId, new Date().toISOString())
    .first<{ target_ok: number; source_ok: number; source_id: string }>();
  if (row?.target_ok === 1 && row.source_ok === 1) {
    await dropTunnel(env, row.source_id);
  }
}

const readMove = (db: D1Database, moveId: string) =>
  db
    .prepare(
      "SELECT m.project, m.source_id, m.target_id, m.prepared, m.document, m.state, s.name AS source, t.name AS target FROM moves m JOIN nodes s ON s.id = m.source_id JOIN nodes t ON t.id = m.target_id WHERE m.id = ?",
    )
    .bind(moveId)
    .first<MoveRow>();

async function pointAddresses(env: Env, move: MoveRow, hostnames: string[]) {
  const db = env.DB;
  const { results } = await db
    .prepare(
      "SELECT w.hostname, t.tunnel_id FROM web_addresses w LEFT JOIN tunnels t ON t.node_id = w.node_id WHERE w.node_id = ?1 AND w.hostname IN (SELECT value FROM json_each(?2)) ORDER BY w.hostname",
    )
    .bind(move.target_id, JSON.stringify(hostnames))
    .all<{ hostname: string; tunnel_id: string | null }>();
  if (results.length === 0) return;
  const connected = await connect(env).catch((error: unknown) => ({ error }));
  const now = new Date().toISOString();
  for (const { hostname, tunnel_id } of results) {
    let message: string | null = null;
    try {
      if ("error" in connected) throw connected.error;
      if (!tunnel_id) throw new Error(`${move.target} has no tunnel`);
      await connected.cf.point(connected.zoneId, hostname, tunnel_id);
    } catch (error) {
      message = `${hostname} is set on ${move.target}, but Cloudflare refused: ${reason(error)}. Save it again.`;
    }
    await db
      .prepare(
        "UPDATE web_addresses SET state = ?1, message = ?2, updated_at = ?3 WHERE hostname = ?4 AND node_id = ?5",
      )
      .bind(message ? "failed" : "open", message, now, hostname, move.target_id)
      .run();
  }
}

async function publishMoved(env: Env, moveId: string, move: MoveRow) {
  if (!move.document) return;
  const { signed, change, detail } = JSON.parse(move.document) as {
    signed: string;
    change: string;
    detail: string | null;
  };
  const published = await env.DB.prepare(
    "SELECT 1 FROM network_documents WHERE signed = ?",
  )
    .bind(signed)
    .first();
  if (published) return;
  const outcome = await publishDocument(env, signed, change, detail);
  if ("refusal" in outcome) {
    await addNote(
      env.DB,
      moveId,
      `Connections changed during the move, so the rules that reach ${move.project} still name ${move.source}; change them in Connections.`,
    );
  }
}

export async function finishMove(
  env: Env,
  moveId: string,
  ok: boolean,
  message: string,
): Promise<void> {
  const db = env.DB;
  const move = await readMove(db, moveId);
  if (move?.state !== "running") return;
  if (!ok) {
    await db
      .prepare(
        "UPDATE moves SET target_ok = 0, message = ?2, document = NULL WHERE id = ?1",
      )
      .bind(moveId, message)
      .run();
    await dropTunnel(env, move.target_id);
    await settleMove(env, moveId);
    await announce(env, ["stacks", "fleet"]);
    return;
  }
  const { containers, hostnames } = JSON.parse(move.prepared) as Prepared;
  const names = JSON.stringify(containers);
  const now = new Date().toISOString();
  await db.batch([
    db
      .prepare(
        "DELETE FROM checks WHERE node_id = ?1 AND container IN (SELECT value FROM json_each(?3)) AND EXISTS (SELECT 1 FROM checks c WHERE c.node_id = ?2 AND c.container = checks.container)",
      )
      .bind(move.target_id, move.source_id, names),
    db
      .prepare(
        "UPDATE checks SET node_id = ?1 WHERE node_id = ?2 AND container IN (SELECT value FROM json_each(?3))",
      )
      .bind(move.target_id, move.source_id, names),
    db
      .prepare(
        "UPDATE web_addresses SET node_id = ?1, updated_at = ?3 WHERE node_id = ?2 AND hostname IN (SELECT value FROM json_each(?4))",
      )
      .bind(move.target_id, move.source_id, now, JSON.stringify(hostnames)),
  ]);
  await pointAddresses(env, move, hostnames);
  await publishMoved(env, moveId, move);
  await pushChecks(env, move.source_id);
  await pushChecks(env, move.target_id);
  await db
    .prepare("UPDATE moves SET target_ok = 1, message = ?2 WHERE id = ?1")
    .bind(moveId, message)
    .run();
  await settleMove(env, moveId);
  await announce(env, ["stacks", "checks", "fleet"]);
}

export async function sourceDone(
  env: Env,
  moveId: string,
  ok: boolean,
  message: string,
): Promise<void> {
  await env.DB.prepare(
    `UPDATE moves SET source_ok = ?3, note = CASE WHEN message IS ?2 THEN note ELSE ${NOTE} END WHERE id = ?1 AND state = 'running'`,
  )
    .bind(moveId, message, ok ? 1 : 0)
    .run();
  await settleMove(env, moveId);
  await announce(env, ["stacks", "fleet"]);
}

export async function moveResult(
  env: Env,
  nodeId: string,
  actionId: string,
  ok: boolean,
  message: string,
): Promise<void> {
  const move = await env.DB.prepare(
    "SELECT id, receive_id = ?1 AS receiving FROM moves WHERE state = 'running' AND ((receive_id = ?1 AND target_id = ?2) OR (move_id = ?1 AND source_id = ?2))",
  )
    .bind(actionId, nodeId)
    .first<{ id: string; receiving: number }>();
  if (!move) return;
  await (move.receiving ? finishMove : sourceDone)(env, move.id, ok, message);
}
