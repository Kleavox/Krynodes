import { readFileSync } from "node:fs";

import { compareVersions, type NetworkDocument } from "@krynodes/protocol";
import { describe, expect, it } from "vitest";

import {
  NO_PATH_RETRY_MS,
  PATHS_MIN_AGENT,
  PUNCH_FOR_MS,
  RELAY_PROVE_MS,
  RETRY_DIRECT_MS,
  STUCK_AFTER_MS,
  pairKey,
  pathRows,
  pathsFor,
  relaysFor,
  stepPaths,
  type PathWorld,
  type Paths,
} from "./paths";

const S1 = "11111111-1111-4111-8111-111111111111";
const S2 = "22222222-2222-4222-8222-222222222222";
const L1 = "33333333-3333-4333-8333-333333333333";
const S3 = "44444444-4444-4444-8444-444444444444";
const N1 = "55555555-5555-4555-8555-555555555555";
const N2 = "66666666-6666-4666-8666-666666666666";
const N3 = "77777777-7777-4777-8777-777777777777";

const T0 = 1_000_000;
const UP = T0 - 100_000;
const NONE = new Set<string>();
const SERVERS = [S1, S2, S3];

const wgKey = (n: number) => Buffer.alloc(32, n).toString("base64");

type Member = NetworkDocument["members"][number];

const member = (node: string, n: number, extra: Partial<Member> = {}) =>
  ({
    node,
    name: `server-${n}`,
    address: `10.88.37.${n}`,
    key: wgKey(n),
    signer: wgKey(n + 100),
    sealKey: Buffer.alloc(65, n).toString("base64url"),
    port: 51820,
    mtu: null,
    endpoint: `203.0.113.${n}:51820`,
    nat: false,
    psk: {},
    ...extra,
  }) satisfies Member;

const behind = (node: string, n: number) =>
  member(node, n, { nat: true, endpoint: null });

const laptop = (node: string, n: number, relay: Member["relay"]) =>
  member(node, n, { kind: "laptop", nat: true, endpoint: null, relay });

const documentOf = (members: Member[]): NetworkDocument => ({
  v: 1,
  version: 4,
  range: "10.88.37.0/24",
  port: 51820,
  mtu: 1420,
  members,
  blocked: [],
  allow: [],
});

const document = documentOf([
  member(S1, 1),
  member(S2, 2),
  laptop(L1, 3, { [N1]: 51920, [N2]: 51921 }),
  member(S3, 4),
  behind(N1, 5),
  behind(N2, 6),
]);

type Link = NonNullable<ReturnType<PathWorld["links"]["get"]>>;

const link = (
  a: string,
  b: string,
  ms: number | null = 10,
  answering = true,
  since = UP,
  heard: number | null = null,
): [string, Link] => [pairKey(a, b), { answering, since, ms, heard }];

const nodesOf = (doc: NetworkDocument) => doc.members.map((one) => one.node);

function around(doc: NetworkDocument) {
  const open = (one: Member) =>
    one.kind !== "laptop" && !one.nat && one.endpoint !== null;
  return doc.members.flatMap((a, i) =>
    doc.members
      .slice(i + 1)
      .filter((b) => open(a) || open(b))
      .map((b) => link(a.node, b.node)),
  );
}

const world = (
  over: Partial<PathWorld> & { stuck?: [string, string][] } = {},
): PathWorld => {
  const { stuck = [[N1, N2]], ...rest } = over;
  const doc = over.document ?? document;
  return {
    now: T0,
    document: doc,
    online: new Map(nodesOf(doc).map((node) => [node, UP])),
    capable: new Set(nodesOf(doc)),
    links: new Map([
      ...around(doc),
      ...stuck.map(([a, b]) => link(a, b, null, false)),
    ]),
    seen: new Map(),
    ...rest,
  };
};

const without = (w: PathWorld, gone: string[]) =>
  new Map([...w.online].filter(([node]) => !gone.includes(node)));

const deafTo = (w: PathWorld, node: string, peers: string[]) =>
  new Map([...w.links, ...peers.map((peer) => link(node, peer, null, false))]);

const PAIR = pairKey(N1, N2);
const SEEN = new Map([
  [N1, "198.51.100.5:41000"],
  [N2, "198.51.100.6:42000"],
]);

describe("path engine", () => {
  it("a pair that answers stays direct", () => {
    const answers = world({
      stuck: [],
      links: new Map([...around(document), link(N1, N2, 12)]),
    });
    const step = stepPaths({}, answers, NONE);
    expect(step.paths).toEqual({});
    expect(step.next).toBeNull();
  });

  it("a stuck pair tries direct with each other's seen endpoints after 15 s, not before", () => {
    const early = world({ now: UP + STUCK_AFTER_MS - 1, seen: SEEN });
    const before = stepPaths({}, early, NONE);
    expect(before.paths).toEqual({});
    expect(before.next).toBe(UP + STUCK_AFTER_MS);

    const due = world({ now: UP + STUCK_AFTER_MS, seen: SEEN });
    const step = stepPaths({}, due, NONE);
    expect(step.paths).toEqual({
      [PAIR]: { state: "trying", since: due.now, relay: null },
    });
    expect(step.next).toBe(due.now + PUNCH_FOR_MS);
    expect(pathsFor(N1, step.paths, due)).toEqual([
      { node: N2, endpoint: "198.51.100.6:42000" },
    ]);
    expect(pathsFor(N2, step.paths, due)).toEqual([
      { node: N1, endpoint: "198.51.100.5:41000" },
    ]);
    expect(pathsFor(S1, step.paths, due)).toEqual([]);
  });

  it("a punched pair that answers goes back to direct and frees nothing else", () => {
    const other = pairKey(N1, S3);
    const previous: Paths = {
      [PAIR]: {
        state: "trying",
        since: T0 - 5_000,
        relay: { via: S1, port: 51922 },
      },
      [other]: {
        state: "relay",
        since: T0 - 9_000,
        via: S1,
        port: 51923,
        tried: T0 - 9_000,
      },
    };
    const punched = world({
      stuck: [],
      links: new Map([
        ...around(document),
        link(N1, N2, 30, true, UP, T0 - 1_000),
      ]),
    });
    const step = stepPaths(previous, punched, NONE);
    expect(step.paths).toEqual({ [other]: previous[other] });
    expect(relaysFor(S1, step.paths)).toEqual([{ port: 51923, a: S3, b: N1 }]);
  });

  it("a failed punch relays through the fastest open server on the highest free port, skipping signed laptop relay ports", () => {
    const previous: Paths = {
      [PAIR]: { state: "trying", since: T0 - PUNCH_FOR_MS, relay: null },
    };
    const links = new Map([
      ...around(document),
      link(S1, N1, 30),
      link(S1, N2, 40),
      link(S2, N1, 10),
      link(S2, N2, 10),
      link(S3, N1, null),
      link(S3, N2, 5),
      link(N1, N2, null, false),
    ]);
    const w = world({ links });
    const step = stepPaths(previous, w, NONE);
    expect(step.paths).toEqual({
      [PAIR]: { state: "relay", since: T0, via: S2, port: 52175, tried: T0 },
    });
    expect(step.next).toBe(T0 + RELAY_PROVE_MS);
    expect(relaysFor(S2, step.paths)).toEqual([{ port: 52175, a: N1, b: N2 }]);
    expect(pathsFor(N1, step.paths, w)).toEqual([
      { node: N2, endpoint: "203.0.113.2:52175" },
    ]);

    const top = documentOf([
      ...document.members.filter((one) => one.node !== L1),
      laptop(L1, 3, { [N1]: 52175, [N2]: 52174 }),
    ]);
    expect(
      stepPaths(previous, world({ document: top, links }), NONE).paths[PAIR],
    ).toMatchObject({ state: "relay", port: 52173 });

    const tie = world({
      links: new Map([
        ...around(document),
        link(N1, N2, null, false),
        link(S1, N1, 10),
        link(S2, N1, 10),
      ]),
    });
    expect(stepPaths(previous, tie, NONE).paths[PAIR]).toMatchObject({
      state: "relay",
      via: S1,
    });
  });

  it("with no open server answering both ends the pair has no path, and tries again after 60 s", () => {
    const base = world({ seen: SEEN });
    const failing = { ...base, online: without(base, SERVERS) };
    const step = stepPaths(
      { [PAIR]: { state: "trying", since: T0 - PUNCH_FOR_MS, relay: null } },
      failing,
      NONE,
    );
    expect(step.paths).toEqual({ [PAIR]: { state: "none", since: T0 } });
    expect(step.next).toBe(T0 + NO_PATH_RETRY_MS);
    expect(pathsFor(N1, step.paths, failing)).toEqual([]);
    expect(relaysFor(S1, step.paths)).toEqual([]);

    const waiting = { ...failing, now: T0 + NO_PATH_RETRY_MS - 1 };
    expect(stepPaths(step.paths, waiting, NONE).paths).toEqual(step.paths);

    const again = { ...failing, now: T0 + NO_PATH_RETRY_MS };
    expect(stepPaths(step.paths, again, NONE).paths).toEqual({
      [PAIR]: { state: "trying", since: again.now, relay: null },
    });

    const answers = {
      ...failing,
      links: new Map([...failing.links, link(N1, N2, 20)]),
    };
    expect(stepPaths(step.paths, answers, NONE).paths).toEqual({});
  });

  it("a relay whose server stops answering an end moves to another server and releases its port", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - 60_000,
      },
    };
    const base = world({
      stuck: [],
      links: new Map([...around(document), link(N1, N2, 20)]),
    });
    const moves = (w: PathWorld) => stepPaths(previous, w, NONE).paths;

    const deaf = moves({ ...base, links: deafTo(base, S1, [N2]) });
    expect(deaf[PAIR]).toMatchObject({ state: "relay", via: S2 });
    expect(relaysFor(S1, deaf)).toEqual([]);
    expect(relaysFor(S2, deaf)).toEqual([{ port: 52175, a: N1, b: N2 }]);

    const older = moves({ ...base, capable: new Set([S2, S3, N1, N2, L1]) });
    expect(older[PAIR]).toMatchObject({ via: S2 });

    const alone = world({
      document: documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]),
      stuck: [],
    });
    const lonely = moves({ ...alone, links: deafTo(alone, S1, [N1, N2]) });
    expect(lonely[PAIR]).toEqual({ state: "none", since: T0 });
    expect(relaysFor(S1, lonely)).toEqual([]);

    expect(moves(base)).toEqual(previous);
  });

  it("a relay survives its meeting point leaving the hub while its links still answer", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - 60_000,
      },
    };
    const base = world({
      stuck: [],
      links: new Map([...around(document), link(N1, N2, 20)]),
    });
    const away = {
      ...base,
      online: without(base, [S1]),
      capable: new Set([S2, S3, N1, N2, L1]),
    };
    const step = stepPaths(previous, away, NONE);
    expect(step.paths).toEqual(previous);
    expect(relaysFor(S1, step.paths)).toEqual([{ port: 51922, a: N1, b: N2 }]);
    const choosing = stepPaths(
      { [PAIR]: { state: "trying", since: T0 - PUNCH_FOR_MS, relay: null } },
      { ...away, links: new Map([...base.links, link(N1, N2, null, false)]) },
      NONE,
    );
    expect(choosing.paths[PAIR]).toMatchObject({ state: "relay", via: S2 });
  });

  it("a pair with an end offline is frozen: kept unchanged, with no deadline, until it is cut or found incapable", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - RETRY_DIRECT_MS,
      },
    };
    const base = world({ seen: SEEN });
    const gone = { ...base, online: without(base, [N2]) };
    for (const w of [gone, { ...gone, links: deafTo(gone, S1, [N2]) }]) {
      const step = stepPaths(previous, w, new Set([PAIR]));
      expect(step.paths).toEqual(previous);
      expect(step.next).toBeNull();
      expect(relaysFor(S1, step.paths)).toEqual([
        { port: 51922, a: N1, b: N2 },
      ]);
      expect(pathsFor(N1, step.paths, w)).toEqual([
        { node: N2, endpoint: "203.0.113.1:51922" },
      ]);
    }
    const trying: Paths = {
      [PAIR]: { state: "trying", since: T0 - 1_000, relay: null },
    };
    const later = { ...gone, now: T0 + PUNCH_FOR_MS };
    expect(stepPaths(trying, later, NONE)).toEqual({
      paths: trying,
      next: null,
    });
    expect(pathsFor(N1, trying, later)).toEqual([
      { node: N2, endpoint: "198.51.100.6:42000" },
    ]);

    const incapable = { ...gone, capable: new Set([S1, S2, S3, L1, N2]) };
    expect(stepPaths(previous, incapable, NONE).paths).toEqual({});
    const cut = documentOf(
      document.members.map((one) =>
        one.node === N2 ? { ...one, cut: true as const } : one,
      ),
    );
    expect(stepPaths(previous, { ...gone, document: cut }, NONE).paths).toEqual(
      {},
    );
  });

  it("a seen endpoint change retries direct and falls back to the same relay after 20 s", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - 60_000,
      },
    };
    const w = world({
      seen: SEEN,
      stuck: [],
      links: new Map([...around(document), link(N1, N2, 20)]),
    });
    const quiet = stepPaths(previous, w, NONE);
    expect(quiet.paths).toEqual(previous);
    expect(quiet.next).toBe(T0 - 60_000 + RETRY_DIRECT_MS);

    const trying = stepPaths(previous, w, new Set([PAIR]));
    expect(trying.paths).toEqual({
      [PAIR]: { state: "trying", since: T0, relay: { via: S1, port: 51922 } },
    });
    expect(trying.next).toBe(T0 + PUNCH_FOR_MS);
    expect(pathsFor(N1, trying.paths, w)).toEqual([
      { node: N2, endpoint: "198.51.100.6:42000" },
    ]);
    expect(relaysFor(S1, trying.paths)).toEqual([
      { port: 51922, a: N1, b: N2 },
    ]);

    const waiting = { ...w, now: T0 + PUNCH_FOR_MS - 1 };
    expect(stepPaths(trying.paths, waiting, NONE).paths).toEqual(trying.paths);

    const failed = { ...w, now: T0 + PUNCH_FOR_MS };
    expect(stepPaths(trying.paths, failed, NONE).paths).toEqual({
      [PAIR]: {
        state: "relay",
        since: failed.now,
        via: S1,
        port: 51922,
        tried: failed.now,
      },
    });

    const slow = { ...w, now: T0 - 60_000 + RETRY_DIRECT_MS };
    expect(stepPaths(previous, slow, NONE).paths[PAIR]).toMatchObject({
      state: "trying",
      relay: { via: S1, port: 51922 },
    });

    const lost = { ...failed, links: deafTo(failed, S1, [N1]) };
    expect(stepPaths(trying.paths, lost, NONE).paths[PAIR]).toMatchObject({
      state: "relay",
      via: S2,
    });
    expect(
      stepPaths(trying.paths, { ...waiting, links: lost.links }, NONE).paths[
        PAIR
      ],
    ).toEqual({ state: "trying", since: T0, relay: null });
  });

  it("a pair with an older agent is never managed, and its row shows today's path", () => {
    const old = world({
      capable: new Set([S1, S2, S3, L1, N2]),
      links: new Map([
        ...around(document),
        link(N1, N2, null, false),
        link(L1, N1),
      ]),
    });
    const previous: Paths = {
      [PAIR]: { state: "trying", since: T0 - 1_000, relay: null },
      [pairKey(N1, S1)]: {
        state: "relay",
        since: T0,
        via: S2,
        port: 51925,
        tried: T0,
      },
    };
    expect(stepPaths(previous, old, NONE).paths).toEqual({});
    const later = { ...old, now: T0 + RETRY_DIRECT_MS };
    expect(stepPaths({}, later, NONE)).toEqual({ paths: {}, next: null });

    const rows = pathRows(previous, old, {});
    const row = (a: string, b: string) =>
      rows.find((one) => one.a === a && one.b === b);
    expect(row(L1, N1)).toEqual({
      a: L1,
      b: N1,
      state: "relay",
      via: S1,
      managed: false,
    });
    expect(row(N1, N2)).toEqual({
      a: N1,
      b: N2,
      state: "none",
      via: null,
      managed: false,
    });
    expect(row(S1, N1)).toEqual({
      a: S1,
      b: N1,
      state: "direct",
      via: null,
      managed: false,
    });
    const answers = {
      ...old,
      links: new Map([...old.links, link(N1, N2, 12)]),
    };
    expect(
      pathRows(previous, answers, {}).find(
        (one) => one.b === N2 && one.a === N1,
      ),
    ).toEqual({
      a: N1,
      b: N2,
      state: "direct",
      via: null,
      managed: false,
    });
    const live = pathRows({}, world(), {});
    expect(live.find((one) => one.a === N1 && one.b === N2)).toMatchObject({
      state: "none",
      via: null,
    });
    expect(live.find((one) => one.a === S1 && one.b === N1)).toMatchObject({
      state: "direct",
    });
    const unseen = world({ capable: old.capable, stuck: [] });
    expect(
      pathRows(previous, unseen, {}).find(
        (one) => one.b === N2 && one.a === N1,
      ),
    ).toBeUndefined();
    expect(
      pathRows({}, old, { [L1]: S3 }).find(
        (one) => one.a === L1 && one.b === N1,
      ),
    ).toEqual({ a: L1, b: N1, state: "relay", via: S3, managed: false });
  });

  it("a meeting point never carries more than 32 relays", () => {
    const nine = Array.from(
      { length: 9 },
      (_, i) => `8888888${i}-8888-4888-8888-888888888888`,
    );
    const doc = documentOf([
      member(S1, 1),
      ...nine.map((node, i) => behind(node, 20 + i)),
    ]);
    const pairs = nine.flatMap((a, i) =>
      nine.slice(i + 1).map((b): [string, string] => [a, b]),
    );
    expect(pairs).toHaveLength(36);
    const big = world({ document: doc, stuck: pairs });
    const step = stepPaths({}, big, NONE);
    const entries = Object.values(step.paths);
    expect(entries).toHaveLength(36);
    expect(entries.filter((one) => one.state === "relay")).toHaveLength(32);
    expect(entries.filter((one) => one.state === "none")).toHaveLength(4);
    const carried = relaysFor(S1, step.paths);
    expect(carried).toHaveLength(32);
    expect(carried.map((one) => one.port)).toEqual(
      Array.from({ length: 32 }, (_, i) => 52144 + i),
    );
    expect(stepPaths(step.paths, big, NONE).paths).toEqual(step.paths);
  });

  it("a relay kept by a pair that is trying keeps its port and its place on the server", () => {
    const doc = documentOf([...document.members, behind(N3, 7)]);
    const kept = pairKey(N2, N3);
    const previous: Paths = {
      [kept]: {
        state: "trying",
        since: T0 - 1_000,
        relay: { via: S1, port: 51922 },
      },
    };
    const w = world({
      document: doc,
      stuck: [
        [N1, N2],
        [N1, N3],
        [N2, N3],
      ],
    });
    const step = stepPaths(previous, w, NONE);
    expect(step.paths[kept]).toEqual(previous[kept]);
    const ports = Object.values(step.paths).flatMap((one) =>
      one.state === "relay" ? [one.port] : [],
    );
    expect(ports.sort()).toEqual([52174, 52175]);
    expect(relaysFor(S1, step.paths).some((one) => one.port === 51922)).toBe(
      true,
    );
  });

  it("a relay whose port a new signed laptop relay now uses moves to a free port", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 1_000,
        via: S1,
        port: 51921,
        tried: T0 - 1_000,
      },
    };
    const step = stepPaths(previous, world(), NONE);
    expect(step.paths[PAIR]).toMatchObject({ state: "relay", port: 52175 });
  });

  it("a link that answers through the relay during a punch does not end it, and the relay is carried throughout", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - 60_000,
      },
    };
    const through = world({
      seen: SEEN,
      stuck: [],
      links: new Map([
        ...around(document),
        link(N1, N2, 20, true, UP, T0 - 30_000),
      ]),
    });
    const trying = stepPaths(previous, through, new Set([PAIR]));
    expect(trying.paths).toEqual({
      [PAIR]: { state: "trying", since: T0, relay: { via: S1, port: 51922 } },
    });
    const unheard = {
      ...through,
      links: new Map([...through.links, link(N1, N2, 20)]),
    };
    for (const w of [through, unheard]) {
      for (const elapsed of [1_000, PUNCH_FOR_MS - 1]) {
        const held = stepPaths(trying.paths, { ...w, now: T0 + elapsed }, NONE);
        expect(held.paths).toEqual(trying.paths);
        expect(relaysFor(S1, held.paths)).toEqual([
          { port: 51922, a: N1, b: N2 },
        ]);
      }
      const back = { ...w, now: T0 + PUNCH_FOR_MS };
      expect(stepPaths(trying.paths, back, NONE).paths).toEqual({
        [PAIR]: {
          state: "relay",
          since: back.now,
          via: S1,
          port: 51922,
          tried: back.now,
        },
      });
    }
  });

  it("a pair heard answering after the punch began goes back to direct and releases the kept relay", () => {
    const trying: Paths = {
      [PAIR]: {
        state: "trying",
        since: T0 - 5_000,
        relay: { via: S1, port: 51922 },
      },
    };
    const heardAt = (heard: number) =>
      world({
        stuck: [],
        links: new Map([
          ...around(document),
          link(N1, N2, 20, true, UP, heard),
        ]),
      });
    for (const heard of [T0 - 5_000, T0 - 1_000]) {
      const step = stepPaths(trying, heardAt(heard), NONE);
      expect(step.paths).toEqual({});
      expect(relaysFor(S1, step.paths)).toEqual([]);
    }
    expect(stepPaths(trying, heardAt(T0 - 5_001), NONE).paths).toEqual(trying);
  });

  it("a signed laptop-to-NAT pair is never punched: stuck goes straight to a relay and it stays there until the relay breaks", () => {
    const pair = pairKey(L1, N1);
    const stuck = world({
      seen: new Map([...SEEN, [L1, "198.51.100.7:43000"]]),
      stuck: [[L1, N1]],
    });
    const step = stepPaths({}, stuck, NONE);
    expect(step.paths).toEqual({
      [pair]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
    });
    expect(step.next).toBe(T0 + RELAY_PROVE_MS);

    const later = {
      ...stuck,
      now: T0 + RETRY_DIRECT_MS,
      links: new Map([...stuck.links, link(L1, N1, 30)]),
    };
    const kept = stepPaths(step.paths, later, new Set([pair]));
    expect(kept.paths).toEqual(step.paths);
    expect(kept.next).toBeNull();

    const broken = { ...stuck, links: deafTo(stuck, S1, [N1]) };
    expect(stepPaths(step.paths, broken, NONE).paths[pair]).toMatchObject({
      state: "relay",
      via: S2,
    });

    const old: Paths = {
      [pair]: { state: "trying", since: T0 - 1_000, relay: null },
    };
    expect(stepPaths(old, stuck, NONE).paths[pair]).toMatchObject({
      state: "relay",
      via: S1,
    });

    const closed = { ...stuck, online: without(stuck, SERVERS) };
    const none = stepPaths({}, closed, NONE);
    expect(none.paths).toEqual({ [pair]: { state: "none", since: T0 } });
    const reopened = { ...stuck, now: T0 + NO_PATH_RETRY_MS };
    expect(stepPaths(none.paths, reopened, NONE).paths[pair]).toMatchObject({
      state: "relay",
      via: S1,
    });
  });

  it("a relay is not retried direct while neither end has a known endpoint", () => {
    const previous: Paths = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0 - 60_000,
      },
    };
    const blind = world({
      stuck: [],
      links: new Map([...around(document), link(N1, N2, 20)]),
    });
    const kept = {
      [PAIR]: {
        state: "relay",
        since: T0 - 60_000,
        via: S1,
        port: 51922,
        tried: T0,
      },
    };
    const retried = stepPaths(previous, blind, new Set([PAIR]));
    expect(retried.paths).toEqual(kept);
    expect(retried.next).toBe(T0 + RETRY_DIRECT_MS);
    const slow = { ...blind, now: T0 - 60_000 + RETRY_DIRECT_MS };
    expect(stepPaths(previous, slow, NONE).paths).toEqual({
      [PAIR]: { ...kept[PAIR], tried: slow.now },
    });
    const half = {
      ...blind,
      seen: new Map([[N1, "198.51.100.5:41000"]]),
    };
    expect(
      stepPaths(previous, half, new Set([PAIR])).paths[PAIR],
    ).toMatchObject({ state: "trying" });
  });

  it("a relay that never answers moves to the next server after 45 s, and an answer clears what it avoided", () => {
    const relay = (via: string, port: number, since = T0) => ({
      state: "relay" as const,
      since,
      via,
      port,
      tried: since,
    });
    const previous: Paths = { [PAIR]: relay(S1, 52175) };
    const links = new Map([
      ...around(document),
      link(S1, N1, 5),
      link(S1, N2, 5),
      link(S2, N1, 10),
      link(S2, N2, 10),
      link(N1, N2, null, false),
    ]);
    const silent = world({ links });
    const early = stepPaths(
      previous,
      { ...silent, now: T0 + RELAY_PROVE_MS - 1 },
      NONE,
    );
    expect(early.paths).toEqual(previous);
    expect(early.next).toBe(T0 + RELAY_PROVE_MS);

    const proved = { ...silent, now: T0 + RELAY_PROVE_MS };
    const moved = stepPaths(previous, proved, NONE);
    expect(moved.paths).toEqual({
      [PAIR]: { ...relay(S2, 52175, proved.now), avoid: [S1] },
    });
    expect(relaysFor(S1, moved.paths)).toEqual([]);
    expect(moved.next).toBe(proved.now + RELAY_PROVE_MS);

    const again = { ...silent, now: proved.now + RELAY_PROVE_MS };
    expect(stepPaths(moved.paths, again, NONE).paths[PAIR]).toEqual({
      ...relay(S3, 52175, again.now),
      avoid: [S1, S2],
    });

    const answers = {
      ...again,
      links: new Map([...links, link(N1, N2, 40)]),
    };
    expect(stepPaths(moved.paths, answers, NONE).paths).toEqual({
      [PAIR]: relay(S2, 52175, proved.now),
    });

    const back = world({ links, seen: SEEN, now: T0 + RELAY_PROVE_MS });
    const avoided = {
      [PAIR]: { ...relay(S1, 52175, T0 - RETRY_DIRECT_MS), avoid: [S3] },
    };
    const trying = stepPaths(
      avoided,
      { ...back, links: new Map([...links, link(N1, N2, 40)]) },
      new Set([PAIR]),
    );
    expect(trying.paths[PAIR]).toEqual({
      state: "trying",
      since: back.now,
      relay: { via: S1, port: 52175 },
    });
  });

  it("a relay that never answers with no other server leaves the pair with no path, shown as No path", () => {
    const doc = documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]);
    const silent = world({ document: doc, now: T0 + RELAY_PROVE_MS });
    const previous: Paths = {
      [PAIR]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
    };
    const step = stepPaths(previous, silent, NONE);
    expect(step.paths).toEqual({
      [PAIR]: { state: "none", since: silent.now, avoid: [S1] },
    });
    expect(relaysFor(S1, step.paths)).toEqual([]);
    expect(pathsFor(N1, step.paths, silent)).toEqual([]);
    expect(pathRows(step.paths, silent, {})).toContainEqual({
      a: N1,
      b: N2,
      state: "none",
      via: null,
      managed: true,
    });
    const retried = { ...silent, now: silent.now + NO_PATH_RETRY_MS };
    expect(stepPaths(step.paths, retried, NONE).paths).toEqual({
      [PAIR]: {
        state: "relay",
        since: retried.now,
        via: S1,
        port: 52175,
        tried: retried.now,
      },
    });
  });

  it("a pair whose only meeting point failed once relays through it again after the retry, and stays when it then answers", () => {
    const doc = documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]);
    const silent = world({ document: doc, now: T0 + RELAY_PROVE_MS });
    const none = stepPaths(
      {
        [PAIR]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
      },
      silent,
      NONE,
    ).paths;
    expect(none[PAIR]).toMatchObject({ state: "none", avoid: [S1] });
    const retried = { ...silent, now: silent.now + NO_PATH_RETRY_MS };
    const again = stepPaths(none, retried, NONE).paths;
    expect(again[PAIR]).toEqual({
      state: "relay",
      since: retried.now,
      via: S1,
      port: 52175,
      tried: retried.now,
    });
    const answers = {
      ...retried,
      now: retried.now + 2 * RELAY_PROVE_MS,
      links: new Map([...retried.links, link(N1, N2, 40)]),
    };
    expect(stepPaths(again, answers, NONE).paths).toEqual(again);
  });

  it("a trying pair frozen by an end going away punches for a full 20 s once the end is back", () => {
    const trying: Paths = {
      [PAIR]: { state: "trying", since: T0, relay: null },
    };
    const back = T0 + 30_000;
    const base = world({ seen: SEEN });
    const online = new Map([...base.online, [N2, back]]);
    const returned = stepPaths(trying, { ...base, online, now: back }, NONE);
    expect(returned.paths).toEqual(trying);
    expect(returned.next).toBe(back + PUNCH_FOR_MS);
    const late = { ...base, online, now: back + PUNCH_FOR_MS - 1 };
    expect(stepPaths(trying, late, NONE).paths).toEqual(trying);
    const over = { ...base, online, now: back + PUNCH_FOR_MS };
    expect(stepPaths(trying, over, NONE).paths[PAIR]).toMatchObject({
      state: "relay",
      via: S1,
    });
  });

  it("an unproven relay whose punch ends after its 45 s is re-chosen, not restored, and every state has a deadline", () => {
    const relay: Paths = {
      [PAIR]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
    };
    const lonely = documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]);
    for (const doc of [document, lonely]) {
      const silent = world({ document: doc, seen: SEEN });
      const first = stepPaths(relay, { ...silent, now: T0 }, NONE);
      expect(first.next).toBe(T0 + RELAY_PROVE_MS);
      const retry = T0 + 30_000;
      const trying = stepPaths(
        relay,
        { ...silent, now: retry },
        new Set([PAIR]),
      );
      expect(trying.paths[PAIR]).toMatchObject({
        state: "trying",
        relay: { via: S1, since: T0 },
      });
      expect(trying.next).toBe(retry + PUNCH_FOR_MS);
      const ended = retry + PUNCH_FOR_MS;
      const after = stepPaths(trying.paths, { ...silent, now: ended }, NONE);
      if (doc === document) {
        expect(after.paths[PAIR]).toMatchObject({
          state: "relay",
          via: S2,
          since: ended,
          avoid: [S1],
        });
        expect(after.next).toBe(ended + RELAY_PROVE_MS);
      } else {
        expect(after.paths[PAIR]).toEqual({
          state: "none",
          since: ended,
          avoid: [S1],
        });
        expect(after.next).toBe(ended + NO_PATH_RETRY_MS);
      }
    }
  });

  it("an unproven relay that goes back to trying twice is still re-chosen 45 s after it began", () => {
    const silent = world({ seen: SEEN });
    let paths: Paths = {
      [PAIR]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
    };
    const step = (now: number, retry = NONE) => {
      const stepped = stepPaths(paths, { ...silent, now }, retry);
      paths = stepped.paths;
      return stepped;
    };
    expect(step(T0 + 1_000, new Set([PAIR])).paths[PAIR]).toMatchObject({
      state: "trying",
    });
    expect(step(T0 + 1_000 + PUNCH_FOR_MS).paths[PAIR]).toMatchObject({
      state: "relay",
      via: S1,
      since: T0,
    });
    step(T0 + 2_000 + PUNCH_FOR_MS, new Set([PAIR]));
    const second = step(T0 + 2_000 + 2 * PUNCH_FOR_MS);
    expect(second.paths[PAIR]).toMatchObject({
      state: "relay",
      via: S1,
      since: T0,
    });
    expect(second.next).toBe(T0 + RELAY_PROVE_MS);
    expect(step(T0 + RELAY_PROVE_MS).paths[PAIR]).toMatchObject({
      state: "relay",
      via: S2,
      avoid: [S1],
    });
  });

  it("a pinned laptop-to-NAT pair also leaves a dead relay", () => {
    const pair = pairKey(L1, N1);
    const previous: Paths = {
      [pair]: { state: "relay", since: T0, via: S1, port: 52175, tried: T0 },
    };
    const dead = world({ stuck: [[L1, N1]], now: T0 + RELAY_PROVE_MS });
    expect(stepPaths(previous, dead, NONE).paths[pair]).toEqual({
      state: "relay",
      since: dead.now,
      via: S2,
      port: 52175,
      tried: dead.now,
      avoid: [S1],
    });
  });

  it("a pair with no meeting point but its own ends has no path and waits for one without a deadline", () => {
    const lonely = documentOf([behind(N1, 5), behind(N2, 6)]);
    const step = stepPaths({}, world({ document: lonely, seen: SEEN }), NONE);
    expect(step.paths).toEqual({
      [PAIR]: { state: "trying", since: T0, relay: null },
    });
    const failed = world({
      document: lonely,
      seen: SEEN,
      now: T0 + PUNCH_FOR_MS,
    });
    const none = stepPaths(step.paths, failed, NONE);
    expect(none).toEqual({
      paths: { [PAIR]: { state: "none", since: failed.now } },
      next: null,
    });
    const much = { ...failed, now: failed.now + 10 * NO_PATH_RETRY_MS };
    expect(stepPaths(none.paths, much, NONE)).toEqual(none);

    const own = documentOf([member(S1, 1), behind(N1, 5)]);
    const end = pairKey(S1, N1);
    const ends = world({
      document: own,
      stuck: [[S1, N1]],
      links: new Map([link(S1, N1, null, false)]),
      now: T0 + 10 * NO_PATH_RETRY_MS,
    });
    expect(
      stepPaths({ [end]: { state: "none", since: T0 } }, ends, NONE),
    ).toEqual({ paths: { [end]: { state: "none", since: T0 } }, next: null });

    const opened = {
      ...much,
      document: documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]),
      links: new Map([link(S1, N1), link(S1, N2), link(N1, N2, null, false)]),
    };
    expect(stepPaths(none.paths, opened, NONE).paths[PAIR]).toEqual({
      state: "trying",
      since: opened.now,
      relay: null,
    });
  });

  it("pathsFor and relaysFor list only the node's own pairs", () => {
    const paths: Paths = {
      [PAIR]: {
        state: "trying",
        since: T0,
        relay: { via: S1, port: 51922 },
      },
      [pairKey(N1, S3)]: {
        state: "relay",
        since: T0,
        via: S2,
        port: 51923,
        tried: T0,
      },
      [pairKey(N2, S3)]: { state: "none", since: T0 },
    };
    const w = world({ seen: SEEN });
    expect(pathsFor(N1, paths, w)).toEqual([
      { node: S3, endpoint: "203.0.113.2:51923" },
      { node: N2, endpoint: "198.51.100.6:42000" },
    ]);
    expect(pathsFor(N2, paths, w)).toEqual([
      { node: N1, endpoint: "198.51.100.5:41000" },
    ]);
    expect(pathsFor(S3, paths, w)).toEqual([
      { node: N1, endpoint: "203.0.113.2:51923" },
    ]);
    expect(pathsFor(S1, paths, w)).toEqual([]);
    expect(pathsFor(L1, paths, w)).toEqual([]);
    expect(relaysFor(S1, paths)).toEqual([{ port: 51922, a: N1, b: N2 }]);
    expect(relaysFor(S2, paths)).toEqual([{ port: 51923, a: S3, b: N1 }]);
    expect(relaysFor(S3, paths)).toEqual([]);
    expect(relaysFor(N1, paths)).toEqual([]);

    const moved = world({ seen: new Map([[S2, "198.51.100.9:51820"]]) });
    expect(pathsFor(N1, paths, moved)).toEqual([
      { node: S3, endpoint: "198.51.100.9:51923" },
    ]);

    const hostile = world({
      seen: new Map([
        [N1, "10.88.37.5:41000"],
        [N2, "127.0.0.1:42000"],
        [S2, "[::1]:51820"],
      ]),
    });
    expect(pathsFor(N1, paths, hostile)).toEqual([
      { node: S3, endpoint: "203.0.113.2:51923" },
    ]);
    expect(pathsFor(N2, paths, hostile)).toEqual([]);

    const offline = { ...w, online: without(w, [N2]) };
    expect(pathsFor(N1, paths, offline)).toEqual(pathsFor(N1, paths, w));
  });

  it("pathRows lists every linkable pair once", () => {
    const doc = documentOf([
      member(S1, 1),
      member(S2, 2),
      laptop(L1, 3, { [N1]: 51920 }),
      member(S3, 4, { cut: true }),
      behind(N1, 5),
    ]);
    const w = world({
      document: doc,
      stuck: [],
      links: new Map([...around(doc), link(L1, N1)]),
    });
    const rows = pathRows(
      {
        [pairKey(S1, S2)]: { state: "none", since: T0 },
        [pairKey(N1, S2)]: {
          state: "relay",
          since: T0,
          via: S1,
          port: 51925,
          tried: T0,
        },
        [pairKey(N1, S1)]: { state: "trying", since: T0, relay: null },
      },
      w,
      {},
    );
    const keys = rows.map((one) => pairKey(one.a, one.b));
    expect(keys).toHaveLength(6);
    expect(new Set(keys).size).toBe(6);
    expect(keys.some((key) => key.includes(S3))).toBe(false);
    expect(rows.every((one) => one.a < one.b)).toBe(true);
    const row = (a: string, b: string) =>
      rows.find((one) => one.a === a && one.b === b);
    expect(row(S1, S2)).toEqual({
      a: S1,
      b: S2,
      state: "none",
      via: null,
      managed: true,
    });
    expect(row(S2, N1)).toMatchObject({
      state: "relay",
      via: S1,
      managed: true,
    });
    expect(row(S1, N1)).toMatchObject({ state: "trying", via: null });
    expect(row(S1, L1)).toEqual({
      a: S1,
      b: L1,
      state: "direct",
      via: null,
      managed: false,
    });
    expect(row(L1, N1)).toMatchObject({ state: "relay", via: S1 });
    expect(row(L1, S1)).toBeUndefined();
  });

  it("a pair never measured has no row", () => {
    const doc = documentOf([member(S1, 1), behind(N1, 5), behind(N2, 6)]);
    const unmeasured = world({
      document: doc,
      stuck: [],
      links: new Map([link(S1, N1)]),
    });
    const rows = pathRows({}, unmeasured, {});
    expect(rows).toEqual([
      { a: S1, b: N1, state: "direct", via: null, managed: false },
    ]);
    const old = { ...unmeasured, capable: new Set([S1]) };
    expect(pathRows({}, old, {})).toEqual(rows);
  });
});

describe("the agent version that manages paths", () => {
  it("is not newer than the agent this repository ships", () => {
    expect(
      compareVersions(
        PATHS_MIN_AGENT,
        readFileSync(
          new URL("../../../agent/VERSION", import.meta.url),
          "utf8",
        ).trim(),
      ),
    ).toBeLessThanOrEqual(0);
  });
});
