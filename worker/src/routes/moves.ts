import {
  compareVersions,
  seal,
  signedCommandSchema,
  stackArgsValid,
} from "@krynodes/protocol";
import { z } from "zod";

import type { KrynodesApp, KrynodesContext } from "../env";
import { announce, onlineNodes, sendCommand } from "../fleet/client";
import { MOVE_SILENT_MS, type Prepared, runningMoves } from "../fleet/moves";
import { liveRange, readNetwork, storedDocument } from "../network/view";
import {
  connect,
  isSetUp,
  Refused,
  teamOf,
  tunnelFor,
  viaCloudflare,
} from "../web/addresses";
import { type Action, actionSchema, signedCommandOf, webBusy } from "./actions";
import { checkDocument, documentBodySchema } from "./network";
import { invalidRequest, isUnique, readJson } from "./shared";

const MOVE_MIN_AGENT = "0.7.97";
const SIXTY_FOUR = ["amd64", "x86_64", "arm64", "aarch64"];
const BROWSER = ["secret", "to"];
const MEASURED = ["access", "compose", "network", "images"];
const PROBE = {
  secret: "AA",
  to: "A".repeat(87),
  access: "contained",
  compose: "0".repeat(64),
  network: "",
  images: "0".repeat(64),
};
const MAX_LIST = 50;
const PREPARED_MS = 60 * 60_000;

const prepareSchema = z
  .strictObject({
    source: z.string().min(1).max(64),
    target: z.string().min(1).max(64),
    project: z.string().min(1).max(128),
  })
  .refine((body) => body.source !== body.target);

const startSchema = z.strictObject({
  receive: actionSchema,
  move: actionSchema,
  document: documentBodySchema.optional(),
});

interface End {
  id: string;
  name: string;
  kind: string;
  version: string | null;
  arch: string | null;
  seal_key: string | null;
  inventory: string | null;
  access: string | null;
}

interface Listed {
  docker: string;
  stacks: {
    project: string;
    own: boolean;
    services: { container: string }[];
  }[];
  containers: { name: string; project: string | null }[];
  removed: { project: string }[];
}

interface MoveRow {
  id: string;
  project: string;
  source_id: string;
  target_id: string;
  prepared: string;
  state: string;
  message: string | null;
  note: string | null;
  receive_id: string | null;
  move_id: string | null;
  created_at: string;
  started_at: string | null;
  source: string;
  target: string;
}

const SELECT =
  "SELECT m.*, s.name AS source, t.name AS target FROM moves m JOIN nodes s ON s.id = m.source_id JOIN nodes t ON t.id = m.target_id";

const present = (row: MoveRow, now = Date.now()) => ({
  id: row.id,
  project: row.project,
  source: row.source_id,
  target: row.target_id,
  state: row.state,
  message:
    row.state === "running" &&
    row.started_at !== null &&
    now - Date.parse(row.started_at) > MOVE_SILENT_MS
      ? `Krynodes did not hear how this move ended; look at ${row.target} before starting ${row.project} on ${row.source}.`
      : row.message,
  note: row.note,
  receiveId: row.receive_id,
  moveId: row.move_id,
});

const ends = (db: D1Database, ids: string[]) =>
  db
    .prepare(
      "SELECT n.id, n.name, n.kind, n.version, n.arch, n.seal_key, i.body AS inventory, t.access FROM nodes n LEFT JOIN node_inventory i ON i.node_id = n.id LEFT JOIN node_trust t ON t.node_id = n.id WHERE n.id IN (SELECT value FROM json_each(?1))",
    )
    .bind(JSON.stringify(ids))
    .all<End>()
    .then((rows) => new Map(rows.results.map((row) => [row.id, row])));

const accessOf = (end: End): string[] =>
  end.access ? (JSON.parse(end.access) as string[]) : [];

async function busyEnd(db: D1Database, list: End[]): Promise<string | null> {
  for (const end of list) {
    if ((await runningMoves(db, end.id)).length > 0) {
      return `A move is already running on ${end.name}; wait for it to finish.`;
    }
  }
  return null;
}

function sameArgs(
  action: Action,
  verb: string,
  nodeId: string,
  project: string,
  want: Record<string, string>,
): boolean {
  const command = signedCommandOf(action);
  if (
    !command ||
    action.kind !== "stack" ||
    action.action !== verb ||
    action.nodeId !== nodeId ||
    action.name !== project ||
    command.name !== project ||
    !stackArgsValid("stack", verb, command.args)
  ) {
    return false;
  }
  const rest = Object.entries(command.args as Record<string, string>).filter(
    ([key]) =>
      !BROWSER.includes(key) && !(verb === "receive" && MEASURED.includes(key)),
  );
  return (
    rest.length === Object.keys(want).length &&
    rest.every(([key, value]) => want[key] === value)
  );
}

const credentialOf = (action: Action): string =>
  signedCommandSchema.parse(JSON.parse(action.signed)).grant.credentialId;

async function prepare(
  context: KrynodesContext,
  { source, target, project }: z.infer<typeof prepareSchema>,
) {
  const env = context.env;
  const db = env.DB;
  const refuse = (
    message: string,
    status: 400 | 404 | 409 = 400,
    code = "REFUSED",
  ) => context.json({ code, message }, status);
  const found = await ends(db, [source, target]);
  const from = found.get(source);
  const to = found.get(target);
  if (!from || !to)
    return refuse("The server was not found.", 404, "NOT_FOUND");
  const network = await readNetwork(db);
  const current = liveRange(network)
    ? await storedDocument(db, network!.version)
    : null;
  const online = await onlineNodes(env);
  for (const end of [from, to]) {
    const member = current?.document.members.find((one) => one.node === end.id);
    if (end.kind !== "server" || !member || member.kind || member.cut) {
      return refuse(`${end.name} is not a server in the private network.`);
    }
    if (!online.has(end.id))
      return refuse(`${end.name} is offline.`, 409, "OFFLINE");
    if (!end.version || compareVersions(end.version, MOVE_MIN_AGENT) < 0) {
      return refuse(
        `${end.name} runs an agent older than ${MOVE_MIN_AGENT}; update it first.`,
      );
    }
    if (!SIXTY_FOUR.includes(end.arch ?? "")) {
      return refuse(
        `${end.name} is not a 64-bit server, so it cannot move stacks.`,
      );
    }
  }
  const listed = (end: End) =>
    end.inventory ? (JSON.parse(end.inventory) as Listed) : null;
  const there = listed(to);
  if (!there)
    return refuse(`${to.name} has not reported its Docker inventory yet.`);
  if (there.docker !== "ready") {
    return refuse(`${to.name} has no Docker ready to receive ${project}.`);
  }
  const here = listed(from);
  const stack = here?.stacks.find((one) => one.project === project && one.own);
  if (!here || !stack) {
    return refuse(
      `${from.name} has no stack named ${project} that Krynodes runs.`,
    );
  }
  if (there.stacks.some((one) => one.project === project)) {
    return refuse(`A stack named ${project} already runs on ${to.name}.`);
  }
  if (there.removed.some((one) => one.project === project)) {
    return refuse(`A stack named ${project} waits in Removed on ${to.name}.`);
  }
  const busy = await busyEnd(db, [from, to]);
  if (busy) return refuse(busy, 409, "BUSY");
  const { results: addresses } = await db
    .prepare(
      "SELECT hostname, service, port, mode, state FROM web_addresses WHERE node_id = ? AND project = ? ORDER BY hostname",
    )
    .bind(source, project)
    .all<{
      hostname: string;
      service: string | null;
      port: number | null;
      mode: string | null;
      state: string;
    }>();
  for (const address of addresses) {
    if (address.state !== "open" || !address.mode) {
      return refuse(
        `${address.hostname} is not open; open it or close it before moving ${project}.`,
      );
    }
    const waiting = await webBusy(db, address.hostname);
    if (waiting) return refuse(waiting, 409, "BUSY");
  }
  for (const end of [from, to]) {
    if (!end.access)
      return refuse(`${end.name} has not reported its trust yet.`);
  }
  if (!accessOf(from).some((id) => accessOf(to).includes(id))) {
    return refuse(
      `None of your passkeys has access to both ${from.name} and ${to.name}. Change access in Passkeys.`,
    );
  }
  const addressOf = (id: string) =>
    current!.document.members.find((one) => one.node === id)!.address;
  const move = { target, address: addressOf(target) };
  const receive: Record<string, string> = {
    source,
    address: addressOf(source),
  };
  if (addresses.length > 0) {
    const team = teamOf(env);
    const allow = addresses.some((one) => one.mode === "allow");
    if (!isSetUp(env)) {
      return refuse("Set the Cloudflare token first.", 409, "NOT_SET_UP");
    }
    if (allow && !team) {
      return refuse(
        "Put the dashboard behind Cloudflare Access first.",
        409,
        "NOT_SET_UP",
      );
    }
    if (!to.seal_key)
      return refuse(`${to.name} cannot open web addresses yet.`);
    try {
      const { cf, account } = await viaCloudflare(connect(env));
      const tunnel = await tunnelFor(db, cf, target, account);
      receive.tunnel = tunnel.tunnel_id;
      receive.account = tunnel.account;
      receive.credentials = await seal(
        to.seal_key,
        await viaCloudflare(cf.credentials(tunnel.account, tunnel.tunnel_id)),
      );
      if (allow) receive.team = team!;
      const entries: string[] = [];
      for (const one of addresses) {
        const aud =
          one.mode === "allow"
            ? await viaCloudflare(
                cf.guard(account, one.hostname, env.ACCESS_AUD!),
              )
            : "-";
        entries.push(
          `${one.hostname}|${one.mode}|${one.service}|${one.port}|${aud}`,
        );
      }
      receive.addresses = entries.join(",");
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      return context.json(
        {
          code: "CLOUDFLARE",
          message: `Cloudflare refused: ${error.message}.`,
        },
        502,
      );
    }
  }
  if (
    !stackArgsValid("stack", "receive", { ...receive, ...PROBE }) ||
    !stackArgsValid("stack", "move", {
      ...move,
      secret: PROBE.secret,
      to: PROBE.to,
    })
  ) {
    return refuse(
      `${to.name} would refuse the settings sent with this stack receive.`,
    );
  }
  const prepared: Prepared = {
    receive,
    move,
    containers: [
      ...new Set([
        ...stack.services.map((one) => one.container),
        ...here.containers
          .filter((one) => one.project === project)
          .map((one) => one.name),
      ]),
    ],
    hostnames: addresses.map((one) => one.hostname),
  };
  const id = crypto.randomUUID();
  await db
    .prepare(
      "INSERT INTO moves (id, project, source_id, target_id, prepared, state, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 'prepared', ?6)",
    )
    .bind(
      id,
      project,
      source,
      target,
      JSON.stringify(prepared),
      new Date().toISOString(),
    )
    .run();
  return context.json({ id, receive, move }, 201);
}

export function registerMoveRoutes(app: KrynodesApp): void {
  app.post("/api/moves", async (context) => {
    const body = prepareSchema.safeParse(await readJson(context));
    if (!body.success) return invalidRequest(context);
    return prepare(context, body.data);
  });

  app.post("/api/moves/:id/start", async (context) => {
    const body = startSchema.safeParse(await readJson(context));
    if (!body.success) return invalidRequest(context);
    const env = context.env;
    const db = env.DB;
    const id = context.req.param("id");
    const refuse = (
      message: string,
      status: 400 | 404 | 409 = 400,
      code = "REFUSED",
    ) => context.json({ code, message }, status);
    const row = await db
      .prepare(`${SELECT} WHERE m.id = ?`)
      .bind(id)
      .first<MoveRow>();
    if (!row) return refuse("The move was not found.", 404, "NOT_FOUND");
    if (row.state !== "prepared") {
      return refuse("This move was already started.", 409, "STARTED");
    }
    if (Date.now() - Date.parse(row.created_at) > PREPARED_MS) {
      return refuse(
        "This move was prepared too long ago; measure it again.",
        409,
        "STALE",
      );
    }
    const prepared = JSON.parse(row.prepared) as Prepared;
    const { receive, move, document } = body.data;
    if (
      !sameArgs(
        receive,
        "receive",
        row.target_id,
        row.project,
        prepared.receive,
      ) ||
      !sameArgs(move, "move", row.source_id, row.project, prepared.move)
    ) {
      return refuse(
        `The signed commands do not match the prepared move of ${row.project}.`,
      );
    }
    const found = await ends(db, [row.source_id, row.target_id]);
    const listed = [found.get(row.source_id)!, found.get(row.target_id)!];
    for (const end of listed) {
      if (
        ![receive, move].every((one) =>
          accessOf(end).includes(credentialOf(one)),
        )
      ) {
        return refuse(
          `This passkey has no access to ${end.name}. Change access in Passkeys.`,
        );
      }
    }
    const busy = await busyEnd(db, listed);
    if (busy) return refuse(busy, 409, "BUSY");
    if (document) {
      const checked = await checkDocument(
        env,
        document.signed,
        document.change,
        document.detail,
      );
      if ("refusal" in checked) {
        const { status, code, message } = checked.refusal;
        return context.json({ code, message }, status);
      }
    }
    const at = Date.now();
    const now = new Date(at).toISOString();
    const insert = (action: Action) =>
      db
        .prepare(
          "INSERT INTO actions (id, node_id, kind, name, action, title, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'sent', ?7)",
        )
        .bind(
          action.id,
          action.nodeId,
          action.kind,
          action.name,
          action.action,
          action.title,
          now,
        );
    let marked: D1Result;
    try {
      [, , marked] = (await db.batch([
        insert(receive),
        insert(move),
        db
          .prepare(
            "UPDATE moves SET state = 'running', receive_id = ?2, move_id = ?3, document = ?4, started_at = ?5 WHERE id = ?1 AND state = 'prepared' AND NOT EXISTS (SELECT 1 FROM moves o WHERE o.id != ?1 AND o.state = 'running' AND o.started_at > ?6 AND (o.source_id IN (?7, ?8) OR o.target_id IN (?7, ?8)))",
          )
          .bind(
            id,
            receive.id,
            move.id,
            document ? JSON.stringify(document) : null,
            now,
            new Date(at - MOVE_SILENT_MS).toISOString(),
            row.source_id,
            row.target_id,
          ),
      ])) as [D1Result, D1Result, D1Result];
    } catch (error) {
      if (!isUnique(error)) throw error;
      return refuse("This action was already sent.", 409, "ACTION_EXISTS");
    }
    const undo = () =>
      db.batch([
        db
          .prepare("DELETE FROM actions WHERE id IN (?1, ?2)")
          .bind(receive.id, move.id),
        db
          .prepare(
            "UPDATE moves SET state = 'prepared', receive_id = NULL, move_id = NULL, document = NULL, started_at = NULL WHERE id = ?1 AND receive_id = ?2",
          )
          .bind(id, receive.id),
      ]);
    if (!marked.meta.changes) {
      await undo();
      const taken = await busyEnd(db, listed);
      return taken
        ? refuse(taken, 409, "BUSY")
        : refuse("This move was already started.", 409, "STARTED");
    }
    const deliver = (action: Action) =>
      sendCommand(env, action.nodeId, {
        type: "command",
        id: action.id,
        kind: action.kind,
        name: action.name,
        action: action.action,
        signed: action.signed,
      });
    let offline: string | null = row.target;
    try {
      if (await deliver(receive)) {
        offline = row.source;
        if (await deliver(move)) offline = null;
      }
    } finally {
      if (offline !== null) await undo();
    }
    if (offline !== null)
      return refuse(`${offline} is offline.`, 409, "OFFLINE");
    await announce(env, ["fleet", "stacks"]);
    return context.json(
      present({
        ...row,
        state: "running",
        receive_id: receive.id,
        move_id: move.id,
      }),
      201,
    );
  });

  app.get("/api/moves/:id", async (context) => {
    const row = await context.env.DB.prepare(`${SELECT} WHERE m.id = ?`)
      .bind(context.req.param("id"))
      .first<MoveRow>();
    if (!row) {
      return context.json(
        { code: "NOT_FOUND", message: "The move was not found." },
        404,
      );
    }
    return context.json(present(row));
  });

  app.get("/api/moves", async (context) => {
    const running = context.req.query("running") === "1";
    const { results } = await context.env.DB.prepare(
      `${SELECT} WHERE (?1 = 0 OR m.state = 'running') ORDER BY m.created_at DESC LIMIT ?2`,
    )
      .bind(running ? 1 : 0, MAX_LIST)
      .all<MoveRow>();
    const now = Date.now();
    return context.json(results.map((row) => present(row, now)));
  });
}
