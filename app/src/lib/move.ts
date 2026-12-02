import {
  imagesHash,
  MOVE_ANSWER,
  networkDocumentSchema,
  stackArgsValid,
  type MoveAnswer,
  type NetworkDocument,
  type NetworkRule,
} from "@krynodes/protocol";

import type { FleetNode, MoveView, PreparedMove } from "../types";
import { currentDocument, movesApi } from "./api";
import { anchored, signers } from "./approve";
import { nextOf } from "./network";
import { sha256 } from "./passkeys";
import { browserStore } from "./pins";
import { describeRule, namesOf, sameRule, sideName } from "./rules";
import { oneTimeKey, seal } from "./seal";
import { buildCommand, openSession, signCommand, signDocument } from "./sign";
import { sealKeyFor, type SealDeps } from "./stacks";

export interface Moved {
  document: NetworkDocument | null;
  changed: NetworkRule[];
  kept: NetworkRule[];
  consumers: { from: string; port: string }[];
  tooMany: boolean;
}

export interface Measured {
  prepared: PreparedMove;
  answer: MoveAnswer;
  document: NetworkDocument;
  hash: string;
  moved: Moved;
}

interface Span {
  first: number;
  last: number;
  protocol: string;
}

type Side = NetworkRule["from"];

const PROTOCOLS = ["tcp", "udp"];
const MAX_ENTRIES = 8;

export const CROWDED =
  "Connections would hold more than 64 rules, so no rule changes; change them in Connections.";
const SECRET_BYTES = 32;
const UNITS = ["B", "kB", "MB", "GB", "TB", "PB"];
const PROCESSOR: Record<string, string> = {
  x86_64: "amd64",
  aarch64: "arm64",
};

const spanOf = (entry: string): Span => {
  const [range = "", protocol = ""] = entry.split("/");
  const [first = 0, last = first] = range.split("-").map(Number);
  return { first, last, protocol };
};

const portText = (span: Span) =>
  span.first === span.last ? `${span.first}` : `${span.first}-${span.last}`;

const entryOf = (span: Span) => `${portText(span)}/${span.protocol}`;

function tidy(spans: Span[]): Span[] {
  const sorted = [...spans].sort(
    (a, b) => a.protocol.localeCompare(b.protocol) || a.first - b.first,
  );
  const joined: Span[] = [];
  for (const span of sorted) {
    const last = joined.at(-1);
    if (last?.protocol === span.protocol && span.first <= last.last + 1) {
      last.last = Math.max(last.last, span.last);
    } else {
      joined.push({ ...span });
    }
  }
  return joined;
}

function cut(span: Span, ports: number[]) {
  const inside: Span[] = [];
  const outside: Span[] = [];
  let at = span.first;
  for (const port of ports) {
    if (port < span.first || port > span.last) continue;
    if (port > at) outside.push({ ...span, first: at, last: port - 1 });
    inside.push({ ...span, first: port, last: port });
    at = port + 1;
  }
  if (at <= span.last) outside.push({ ...span, first: at, last: span.last });
  return { inside, outside };
}

const covered = (spans: Span[], by: Span[]) =>
  spans.every((span) =>
    by.some(
      (one) =>
        one.protocol === span.protocol &&
        one.first <= span.first &&
        span.last <= one.last,
    ),
  );

const sameSide = (a: Side, b: Side) => JSON.stringify(a) === JSON.stringify(b);

const toNode = (rule: NetworkRule, node: string) =>
  "node" in rule.to && rule.to.node === node;

export function movedRules(
  document: NetworkDocument,
  source: string,
  target: string,
  ports: number[],
): Moved {
  const served = [...new Set(ports)].sort((a, b) => a - b);
  const names = namesOf(document);
  let allow: NetworkRule[] = [];
  const kept: NetworkRule[] = [];
  const consumers: Moved["consumers"] = [];
  const adds: { from: Side; spans: Span[] }[] = [];
  const consume = (from: Side, spans: Span[]) => {
    const name = sideName(from, names);
    for (const port of new Set(tidy(spans).map(portText))) {
      if (!consumers.some((one) => one.from === name && one.port === port)) {
        consumers.push({ from: name, port });
      }
    }
  };
  const add = (from: Side, spans: Span[]) => {
    const had = adds.find((one) => sameSide(one.from, from));
    if (had) had.spans.push(...spans);
    else adds.push({ from, spans: [...spans] });
  };
  for (const rule of document.allow) {
    if (!toNode(rule, source)) {
      allow.push(rule);
      continue;
    }
    if (rule.ports === "all") {
      kept.push(rule);
      allow.push(rule);
      continue;
    }
    const parts = rule.ports.map((entry) => cut(spanOf(entry), served));
    const inside = parts.flatMap((part) => part.inside);
    if (inside.length === 0) {
      allow.push(rule);
      continue;
    }
    const outside = parts.flatMap((part) => part.outside);
    if (outside.length > 0) {
      allow.push({ ...rule, ports: outside.map(entryOf) });
    }
    if (!("node" in rule.from && rule.from.node === target)) {
      add(rule.from, inside);
    }
    consume(rule.from, inside);
  }
  if (served.length > 0) {
    const own = PROTOCOLS.flatMap((protocol) =>
      served.map((port) => ({ first: port, last: port, protocol })),
    );
    add({ node: source }, own);
    consume({ node: source }, own);
  }
  for (const { from, spans } of adds) {
    const same = allow.filter(
      (one) => sameSide(one.from, from) && toNode(one, target),
    );
    if (same.some((one) => one.ports === "all")) continue;
    const equal = same[0];
    const had = equal ? (equal.ports as string[]).map(spanOf) : [];
    if (covered(spans, had)) continue;
    const merged: NetworkRule = {
      from,
      to: { node: target },
      ports: tidy([...had, ...spans]).map(entryOf),
    };
    if (equal) allow[allow.indexOf(equal)] = merged;
    else allow.push(merged);
  }
  allow = allow.filter(
    (one, index) => allow.findIndex((other) => sameRule(one, other)) === index,
  );
  const long = allow.filter(
    (one) => one.ports !== "all" && one.ports.length > MAX_ENTRIES,
  );
  if (long.length > 0) {
    return {
      document: null,
      changed: [],
      kept: [...kept, ...long],
      consumers,
      tooMany: false,
    };
  }
  const changed = allow.filter(
    (one) => !document.allow.some((other) => sameRule(one, other)),
  );
  const dropped = document.allow.some(
    (one) => !allow.some((other) => sameRule(one, other)),
  );
  const next =
    changed.length > 0 || dropped
      ? networkDocumentSchema.safeParse({ ...document, allow })
      : null;
  if (next?.success === false) {
    return { document: null, changed: [], kept, consumers, tooMany: true };
  }
  return {
    document: next?.data ?? null,
    changed,
    kept,
    consumers,
    tooMany: false,
  };
}

export function ruleLines(document: NetworkDocument, moved: Moved): string[] {
  const next = moved.document;
  if (!next) return [];
  const names = namesOf(document);
  const gone = document.allow.filter(
    (one) => !next.allow.some((other) => sameRule(one, other)),
  );
  return [
    ...gone.map((one) => `Was: ${describeRule(one, names)}`),
    ...moved.changed.map((one) => `Now: ${describeRule(one, names)}`),
  ];
}

export const keptLine = (
  rule: NetworkRule,
  names: ReadonlyMap<string, string>,
  source: string,
) =>
  rule.ports === "all"
    ? `${sideName(rule.from, names)} may reach every port on ${source}; this rule stays as it is.`
    : `${sideName(rule.from, names)} would need more than ${MAX_ENTRIES} ports in one rule to reach ${sideName(rule.to, names)}, so no rule changes; change them in Connections.`;

export const consumerLine = (
  consumer: Moved["consumers"][number],
  before: string,
  after: string,
  source: string,
) =>
  consumer.from === source
    ? `Other stacks on ${source} may still use 127.0.0.1:${consumer.port} or ${before}:${consumer.port}; change them to ${after}.`
    : `${consumer.from} may still use ${before}:${consumer.port} in its settings; change it to ${after}.`;

export const fullLine = (stack: string, target: string) =>
  `${stack} runs with Full access: its containers can do anything as root on ${target}.`;

const processorOf = (arch: string | null) =>
  arch === null ? null : (PROCESSOR[arch] ?? arch);

export function archLine(
  stack: string,
  source: Pick<FleetNode, "name" | "arch">,
  target: Pick<FleetNode, "name" | "arch">,
): string | null {
  const from = processorOf(source.arch);
  const to = processorOf(target.arch);
  if (from === null || to === null || from === to) return null;
  return `${source.name} is ${from} and ${target.name} is ${to}. Each image runs in its ${to} build of the same release. Most data moves as it is; a database whose files belong to one processor will not start, and ${stack} then runs again on ${source.name}.`;
}

export function sizeText(bytes: number): string {
  if (bytes < 1000) return `${bytes} B`;
  let size = bytes;
  let unit = 0;
  while (size >= 999.95 && unit < UNITS.length - 1) {
    size /= 1000;
    unit += 1;
  }
  const shown = (size * 4) % 4 === 1 ? Math.floor(size * 10) / 10 : size;
  return `${shown.toFixed(1)} ${UNITS[unit]}`;
}

const composeHash = async (text: string) =>
  Array.from(await sha256(new TextEncoder().encode(text)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");

const UNREAD = "The server's answer could not be read.";

export async function readAnswer(
  output: string | null | undefined,
): Promise<MoveAnswer> {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(output ?? "");
  } catch {
    parsed = null;
  }
  const read = MOVE_ANSWER.safeParse(parsed);
  if (!read.success) throw new Error(UNREAD);
  const compose = await composeHash(read.data.text);
  if (compose !== read.data.compose) throw new Error(UNREAD);
  return { ...read.data, compose };
}

export async function moveArgs(
  prepared: Pick<PreparedMove, "receive" | "move">,
  answer: MoveAnswer,
  keys: { source: string; target: string },
) {
  const secret = crypto.getRandomValues(new Uint8Array(SECRET_BYTES));
  try {
    const receive: Record<string, string> = {
      ...prepared.receive,
      access: answer.access,
      network: answer.network.join(","),
      compose: await composeHash(answer.text),
      images: await imagesHash(answer.images),
      secret: await seal(keys.target, secret),
      to: (await oneTimeKey()).to,
    };
    const move: Record<string, string> = {
      ...prepared.move,
      secret: await seal(keys.source, secret),
      to: (await oneTimeKey()).to,
    };
    if (
      !stackArgsValid("stack", "receive", receive) ||
      !stackArgsValid("stack", "move", move)
    ) {
      throw new Error(
        "The servers would refuse this move. Nothing was signed.",
      );
    }
    return { receive, move };
  } finally {
    secret.fill(0);
  }
}

const REFUSAL = "it cannot move stacks";

export async function startMove(
  project: string,
  measured: Measured,
  ends: { source: FleetNode; target: FleetNode; nodes: FleetNode[] },
  deps: SealDeps = {},
): Promise<{ view: MoveView; ids: string[] }> {
  const { source, target } = ends;
  const current = await (deps.current ?? currentDocument)();
  if (!current) throw new Error("There is no private network.");
  const next = measured.moved.document;
  if (current.hash !== measured.hash) {
    throw new Error("Connections changed since Measure; measure it again.");
  }
  const pinned: SealDeps = {
    current: async () => current,
    store: deps.store === undefined ? browserStore() : deps.store,
    check: deps.check,
  };
  if (next) await anchored(current, pinned);
  const keys = {
    source: await sealKeyFor(source, pinned, REFUSAL),
    target: await sealKeyFor(target, pinned, REFUSAL),
  };
  const addressOf = (id: string) =>
    current.document.members.find((one) => one.node === id)?.address;
  const { receive: given, move: sent } = measured.prepared;
  if (
    given.source !== source.id ||
    sent.target !== target.id ||
    given.address !== addressOf(source.id) ||
    sent.address !== addressOf(target.id)
  ) {
    throw new Error(
      "The prepared move does not match these servers; measure it again.",
    );
  }
  const args = await moveArgs(measured.prepared, measured.answer, keys);
  const access = [
    target.trust?.access ?? [],
    ...(next ? [signers(ends.nodes, next.members)] : []),
  ].reduce(
    (shared, list) => shared.filter((id) => list.includes(id)),
    source.trust?.access ?? [],
  );
  if (access.length === 0) {
    throw new Error(
      `None of your passkeys has access to both ${source.name} and ${target.name}. Change access in Passkeys.`,
    );
  }
  const session = await openSession(access);
  const action = async (
    node: FleetNode,
    verb: "receive" | "move",
    title: string,
    given: Record<string, string>,
  ) => {
    const id = crypto.randomUUID();
    const command = buildCommand(session, {
      id,
      nodeId: node.id,
      kind: "stack",
      name: project,
      action: verb,
      args: given,
    });
    return {
      nodeId: node.id,
      id,
      kind: "stack" as const,
      name: project,
      action: verb,
      title,
      signed: await signCommand(session, command),
    };
  };
  const receive = await action(
    target,
    "receive",
    `Receive ${project} from ${source.name}`,
    args.receive,
  );
  const move = await action(
    source,
    "move",
    `Move ${project} to ${target.name}`,
    args.move,
  );
  const document = next
    ? {
        signed: await signDocument(
          session,
          nextOf({ document: next, hash: current.hash }),
        ),
        change: `Move ${project} from ${source.name} to ${target.name}: its rules follow it.`,
        detail:
          ruleLines(measured.document, measured.moved)
            .join("\n")
            .slice(0, 2000) || null,
      }
    : undefined;
  const view = await movesApi.start(measured.prepared.id, {
    receive,
    move,
    ...(document ? { document } : {}),
  });
  return { view, ids: [receive.id, move.id] };
}
