import {
  IPV4,
  links as linkable,
  NETWORK,
  type NetworkDocument,
} from "@krynodes/protocol";

import {
  isLaptop,
  MAX_HINTS,
  meetingFor,
  meetingPoint,
  relayed,
} from "./network";

export const STUCK_AFTER_MS = 15_000;
export const PUNCH_FOR_MS = 20_000;
export const RETRY_DIRECT_MS = 6 * 3_600_000;
export const NO_PATH_RETRY_MS = 60_000;
export const RELAY_PROVE_MS = 45_000;
export const PATHS_MIN_AGENT = "0.7.100";
export const FIRST_RELAY_PORT = NETWORK.relayPort;
export const LAST_RELAY_PORT = NETWORK.lastRelayPort;

const UNKNOWN_MS = 10_000;

type Member = NetworkDocument["members"][number];
type Carried = { via: string; port: number; since?: number };
type Avoid = { avoid?: string[] };

export type PairKey = string;
type PathState =
  | ({ state: "trying"; since: number; relay: Carried | null } & Avoid)
  | ({
      state: "relay";
      since: number;
      via: string;
      port: number;
      tried: number;
    } & Avoid)
  | ({ state: "none"; since: number } & Avoid);
export type Paths = Record<PairKey, PathState>;

interface Link {
  answering: boolean;
  since: number;
  ms: number | null;
  heard: number | null;
}

export interface PathWorld {
  now: number;
  document: NetworkDocument;
  online: ReadonlyMap<string, number>;
  capable: ReadonlySet<string>;
  links: ReadonlyMap<PairKey, Link>;
  seen: ReadonlyMap<string, string>;
}

export interface PathRow {
  a: string;
  b: string;
  state: "direct" | "trying" | "relay" | "none";
  via: string | null;
  managed: boolean;
}

type Pair = [key: PairKey, a: string, b: string];

export const pairKey = (a: string, b: string): PairKey =>
  a < b ? `${a}|${b}` : `${b}|${a}`;

const ends = (key: PairKey) => key.split("|") as [string, string];

const memberOf = (document: NetworkDocument, node: string) =>
  document.members.find((one) => one.node === node);

const carriedBy = (entry: PathState | undefined): Carried | null =>
  entry?.state === "relay"
    ? { via: entry.via, port: entry.port }
    : entry?.state === "trying"
      ? entry.relay
      : null;

function usable(endpoint: string): boolean {
  const colon = endpoint.lastIndexOf(":");
  const host = endpoint.slice(0, colon);
  const port = Number(endpoint.slice(colon + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  if (host.startsWith("[")) {
    return host.endsWith("]") && !/^\[(::|fe[89ab]|ff|fd88:0*88:)/iu.test(host);
  }
  if (!IPV4.test(host)) return false;
  const [first, second] = host.split(".").map(Number) as [number, number];
  return !(
    first === 0 ||
    first === 127 ||
    first >= 224 ||
    (first === 169 && second === 254) ||
    (first === 10 && second === 88)
  );
}

export const publicEndpoint = (endpoint: string) =>
  usable(endpoint) &&
  !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[f[cd])/iu.test(
    endpoint,
  );

export const hostOf = (endpoint: string) =>
  endpoint.slice(0, endpoint.lastIndexOf(":"));

export const portOf = (endpoint: string) =>
  Number(endpoint.slice(endpoint.lastIndexOf(":") + 1));

function endpointOf(world: PathWorld, node: string): string | undefined {
  return [world.seen.get(node), memberOf(world.document, node)?.endpoint].find(
    (one): one is string => typeof one === "string" && usable(one),
  );
}

function pairs(document: NetworkDocument): Pair[] {
  const members = document.members
    .filter((one) => one.cut !== true)
    .sort((x, y) => (x.node < y.node ? -1 : 1));
  return members.flatMap((x, i) =>
    members
      .slice(i + 1)
      .filter((y) => linkable(x, y))
      .map((y): Pair => [`${x.node}|${y.node}`, x.node, y.node]),
  );
}

const incapable = (world: PathWorld, node: string) =>
  world.online.has(node) && !world.capable.has(node);

const frozen = (world: PathWorld, a: string, b: string) =>
  !incapable(world, a) &&
  !incapable(world, b) &&
  !(world.online.has(a) && world.online.has(b));

const signedPorts = (document: NetworkDocument) =>
  new Set(document.members.flatMap((one) => Object.values(one.relay ?? {})));

const quiet = (world: PathWorld, a: string, b: string, since: number) =>
  Math.max(world.online.get(a) ?? 0, world.online.get(b) ?? 0, since);

function laptopBehind(
  document: NetworkDocument,
  a: string,
  b: string,
): string | null {
  const [x, y] = [memberOf(document, a)!, memberOf(document, b)!];
  const [one, other] = isLaptop(x) ? [x, y] : [y, x];
  return isLaptop(one) && relayed(other) ? one.node : null;
}

function serves(
  world: PathWorld,
  point: Member,
  a: string,
  b: string,
  held: boolean,
) {
  const answers = (node: string) =>
    world.links.get(pairKey(point.node, node))?.answering === true;
  return (
    meetingPoint(point) &&
    point.node !== a &&
    point.node !== b &&
    (held
      ? !incapable(world, point.node)
      : world.online.has(point.node) && world.capable.has(point.node)) &&
    answers(a) &&
    answers(b) &&
    endpointOf(world, point.node) !== undefined
  );
}

export function stepPaths(
  previous: Paths,
  world: PathWorld,
  retry: ReadonlySet<PairKey>,
): { paths: Paths; next: number | null } {
  const { now, document } = world;
  const signed = signedPorts(document);
  const listed = pairs(document);
  const managed = listed.filter(
    ([, a, b]) =>
      world.online.has(a) &&
      world.online.has(b) &&
      world.capable.has(a) &&
      world.capable.has(b),
  );
  const open = document.members.filter(meetingPoint).map((one) => one.node);
  const hopeless = (a: string, b: string) =>
    open.every((node) => node === a || node === b);
  const next: Paths = {};
  const choose: [Pair, string[] | undefined][] = [];

  for (const [key, a, b] of listed) {
    const before = previous[key];
    if (before && frozen(world, a, b)) next[key] = before;
  }

  const avoiding = <T extends PathState>(
    entry: T,
    avoid: string[] | undefined,
  ): T => {
    const kept = [...new Set(avoid)].filter((node) => open.includes(node));
    return kept.length > 0 ? { ...entry, avoid: kept } : entry;
  };

  const holds = (carried: Carried, a: string, b: string) => {
    const point = memberOf(document, carried.via);
    return (
      point !== undefined &&
      !signed.has(carried.port) &&
      serves(world, point, a, b, true)
    );
  };

  const punchable = (a: string, b: string) =>
    endpointOf(world, a) !== undefined || endpointOf(world, b) !== undefined;

  const attempt = (pair: Pair, avoid: string[] | undefined) => {
    const [key, a, b] = pair;
    if (laptopBehind(document, a, b) === null && punchable(a, b)) {
      next[key] = avoiding({ state: "trying", since: now, relay: null }, avoid);
    } else {
      choose.push([pair, avoid]);
    }
  };

  for (const pair of managed) {
    const [key, a, b] = pair;
    const before = previous[key];
    const link = world.links.get(key);
    const answers = link?.answering === true;
    const pinned = laptopBehind(document, a, b) !== null;
    if ((before === undefined || before.state === "none") && answers) {
      continue;
    }
    if (before === undefined) {
      if (link && now - quiet(world, a, b, link.since) >= STUCK_AFTER_MS) {
        attempt(pair, undefined);
      }
    } else if (before.state === "none") {
      if (!hopeless(a, b) && now - before.since >= NO_PATH_RETRY_MS) {
        attempt(pair, undefined);
      } else {
        next[key] = before;
      }
    } else if (before.state === "trying") {
      const kept =
        before.relay && holds(before.relay, a, b) ? before.relay : null;
      const punched = link?.heard != null && link.heard >= before.since;
      if (punched && !pinned) continue;
      if (!pinned && now - quiet(world, a, b, before.since) < PUNCH_FOR_MS) {
        next[key] = { ...before, relay: kept };
      } else if (
        kept?.since !== undefined &&
        !answers &&
        now >= quiet(world, a, b, kept.since) + RELAY_PROVE_MS
      ) {
        choose.push([pair, [...(before.avoid ?? []), kept.via]]);
      } else if (kept) {
        next[key] = avoiding(
          { state: "relay", since: now, ...kept, tried: now },
          before.avoid,
        );
      } else {
        choose.push([pair, before.avoid]);
      }
    } else if (!holds(before, a, b)) {
      choose.push([pair, before.avoid]);
    } else if (
      !answers &&
      now >= quiet(world, a, b, before.since) + RELAY_PROVE_MS
    ) {
      choose.push([pair, [...(before.avoid ?? []), before.via]]);
    } else {
      const { avoid: _avoid, ...relay } = before;
      const avoid = answers ? undefined : before.avoid;
      if (
        !pinned &&
        (retry.has(key) || now - before.tried >= RETRY_DIRECT_MS)
      ) {
        next[key] = punchable(a, b)
          ? avoiding(
              {
                state: "trying",
                since: now,
                relay: {
                  via: before.via,
                  port: before.port,
                  ...(answers ? {} : { since: before.since }),
                },
              },
              avoid,
            )
          : avoiding({ ...relay, tried: now }, avoid);
      } else {
        next[key] = avoiding(relay, avoid);
      }
    }
  }

  const used = new Set(signed);
  const load = new Map<string, number>();
  for (const entry of Object.values(next)) {
    const carried = carriedBy(entry);
    if (!carried) continue;
    used.add(carried.port);
    load.set(carried.via, (load.get(carried.via) ?? 0) + 1);
  }
  const cost = (point: Member, node: string) =>
    world.links.get(pairKey(point.node, node))?.ms ?? UNKNOWN_MS;
  for (const [[key, a, b], avoid] of choose) {
    const [best] = document.members
      .filter(
        (point) =>
          !avoid?.includes(point.node) &&
          serves(world, point, a, b, false) &&
          (load.get(point.node) ?? 0) < MAX_HINTS,
      )
      .sort(
        (x, y) =>
          cost(x, a) + cost(x, b) - (cost(y, a) + cost(y, b)) ||
          (x.node < y.node ? -1 : 1),
      );
    let port: number = LAST_RELAY_PORT;
    while (port >= FIRST_RELAY_PORT && used.has(port)) port -= 1;
    if (best && port >= FIRST_RELAY_PORT) {
      next[key] = avoiding(
        { state: "relay", since: now, via: best.node, port, tried: now },
        avoid,
      );
      used.add(port);
      load.set(best.node, (load.get(best.node) ?? 0) + 1);
    } else {
      next[key] = avoiding({ state: "none", since: now }, avoid);
    }
  }

  const paths = Object.fromEntries(
    Object.entries(next).sort(([x], [y]) => (x < y ? -1 : 1)),
  );
  const due = managed.flatMap(([key, a, b]) => {
    const entry = paths[key];
    const link = world.links.get(key);
    if (entry === undefined) {
      return link && !link.answering
        ? [quiet(world, a, b, link.since) + STUCK_AFTER_MS]
        : [];
    }
    if (entry.state === "trying") {
      return [quiet(world, a, b, entry.since) + PUNCH_FOR_MS];
    }
    if (entry.state === "none") {
      return hopeless(a, b) ? [] : [entry.since + NO_PATH_RETRY_MS];
    }
    const prove = quiet(world, a, b, entry.since) + RELAY_PROVE_MS;
    return [
      ...(laptopBehind(document, a, b) === null
        ? [entry.tried + RETRY_DIRECT_MS]
        : []),
      ...(link?.answering !== true && prove > now ? [prove] : []),
    ];
  });
  return { paths, next: due.length > 0 ? Math.min(...due) : null };
}

export function pathsFor(
  node: string,
  paths: Paths,
  world: PathWorld,
): { node: string; endpoint: string }[] {
  return Object.entries(paths)
    .flatMap(([key, entry]) => {
      const [a, b] = ends(key);
      if (a !== node && b !== node) return [];
      const other = a === node ? b : a;
      if (entry.state === "trying") {
        const endpoint = endpointOf(world, other);
        return endpoint ? [{ node: other, endpoint }] : [];
      }
      if (entry.state === "relay") {
        const via = endpointOf(world, entry.via);
        return via
          ? [{ node: other, endpoint: `${hostOf(via)}:${entry.port}` }]
          : [];
      }
      return [];
    })
    .sort((x, y) => (x.node < y.node ? -1 : 1))
    .slice(0, MAX_HINTS);
}

export function relaysFor(
  node: string,
  paths: Paths,
): { port: number; a: string; b: string }[] {
  return Object.entries(paths)
    .flatMap(([key, entry]) => {
      const carried = carriedBy(entry);
      const [a, b] = ends(key);
      return carried?.via === node ? [{ port: carried.port, a, b }] : [];
    })
    .sort((x, y) => x.port - y.port);
}

export function pathRows(
  paths: Paths,
  world: PathWorld,
  meetings: Record<string, string>,
): PathRow[] {
  const { document } = world;
  return pairs(document).flatMap(([key, a, b]): PathRow[] => {
    const entry =
      incapable(world, a) || incapable(world, b) ? undefined : paths[key];
    if (entry) {
      return [
        {
          a,
          b,
          state: entry.state,
          via: entry.state === "relay" ? entry.via : null,
          managed: true,
        },
      ];
    }
    const link = world.links.get(key);
    if (link === undefined) return [];
    if (!link.answering) {
      return [{ a, b, state: "none", via: null, managed: false }];
    }
    const laptop = laptopBehind(document, a, b);
    if (laptop !== null) {
      const via = meetingFor(document, meetings[laptop]);
      return [{ a, b, state: via ? "relay" : "none", via, managed: false }];
    }
    return [{ a, b, state: "direct", via: null, managed: false }];
  });
}
