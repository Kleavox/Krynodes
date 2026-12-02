import {
  imagesHash,
  stackArgsValid,
  type MoveAnswer,
  type NetworkRule,
} from "@krynodes/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  archLine,
  consumerLine,
  CROWDED,
  fullLine,
  keptLine,
  movedRules,
  moveArgs,
  readAnswer,
  ruleLines,
  sizeText,
  startMove,
} from "./move";
import { fromB64url } from "./passkeys";
import { memoryStore } from "./pins";
import { namesOf } from "./rules";
import { endSession } from "./sign";
import {
  ALL_LAPTOPS_TO_ALL_SERVERS,
  network,
  S1,
  S2,
  S3,
} from "./rules-test-utils";
import { open, recipient } from "./seal-test-utils";
import type { FleetNode } from "../types";

const rule = (
  from: NetworkRule["from"],
  to: NetworkRule["to"],
  ports: NetworkRule["ports"],
): NetworkRule => ({ from, to, ports });

const S1_TO_S2_OWN: NetworkRule = rule({ node: S1 }, { node: S2 }, [
  "5432/tcp",
  "5432/udp",
]);

describe("movedRules", () => {
  it("splits a rule to the source and merges the moved port into an equal rule to the target", () => {
    const document = network([
      rule({ node: S3 }, { node: S1 }, ["22/tcp", "5432/tcp"]),
      rule({ node: S3 }, { node: S2 }, ["80/tcp"]),
    ]);
    const moved = movedRules(document, S1, S2, [5432]);
    expect(moved.document?.allow).toEqual([
      rule({ node: S3 }, { node: S1 }, ["22/tcp"]),
      rule({ node: S3 }, { node: S2 }, ["80/tcp", "5432/tcp"]),
      S1_TO_S2_OWN,
    ]);
    expect(moved.changed).toEqual(moved.document?.allow);
    expect(moved.kept).toEqual([]);
  });

  it("drops a target → source rule on the moved port instead of making a self-rule", () => {
    const document = network([rule({ node: S2 }, { node: S1 }, ["5432/tcp"])]);
    const moved = movedRules(document, S1, S2, [5432]);
    expect(moved.document?.allow).toEqual([S1_TO_S2_OWN]);
    expect(
      moved.document?.allow.some(
        (one) => "node" in one.from && one.from.node === S2,
      ),
    ).toBe(false);
  });

  it("adds source → target for the served ports, merged into one that is there", () => {
    expect(movedRules(network([]), S1, S2, [5432]).document?.allow).toEqual([
      S1_TO_S2_OWN,
    ]);
    const had = network([rule({ node: S1 }, { node: S2 }, ["22/tcp"])]);
    const moved = movedRules(had, S1, S2, [5432, 5433]);
    expect(moved.document?.allow).toEqual([
      rule({ node: S1 }, { node: S2 }, [
        "22/tcp",
        "5432-5433/tcp",
        "5432-5433/udp",
      ]),
    ]);
  });

  it("splits a range around the moved ports, per protocol", () => {
    const document = network([
      rule({ node: S3 }, { node: S1 }, ["5000-6000/tcp", "5432/udp"]),
    ]);
    const moved = movedRules(document, S1, S2, [5432, 5433, 6000]);
    expect(moved.document?.allow).toEqual([
      rule({ node: S3 }, { node: S1 }, ["5000-5431/tcp", "5434-5999/tcp"]),
      rule({ node: S3 }, { node: S2 }, [
        "5432-5433/tcp",
        "6000/tcp",
        "5432/udp",
      ]),
      rule({ node: S1 }, { node: S2 }, [
        "5432-5433/tcp",
        "6000/tcp",
        "5432-5433/udp",
        "6000/udp",
      ]),
    ]);
  });

  it("changes nothing when a rule would need more than 8 entries, and says which", () => {
    const eight = [
      "1-10000/tcp",
      "20001/tcp",
      "20002/tcp",
      "20003/tcp",
      "20004/tcp",
      "20005/tcp",
      "20006/tcp",
      "20007/tcp",
    ];
    const document = network([rule({ node: S3 }, { node: S1 }, eight)]);
    const moved = movedRules(document, S1, S2, [5432]);
    expect(moved.document).toBeNull();
    expect(moved.changed).toEqual([]);
    expect(moved.kept).toHaveLength(1);
    expect(moved.kept[0]!.ports).toHaveLength(9);
    expect(keptLine(moved.kept[0]!, namesOf(document), "server-1")).toBe(
      "server-3 would need more than 8 ports in one rule to reach server-1, so no rule changes; change them in Connections.",
    );
  });

  it("changes nothing when Connections would hold more than 64 rules, and says so", () => {
    const fillers = Array.from({ length: 63 }, (_, index) =>
      rule({ node: S2 }, { node: S3 }, [`${1000 + index}/tcp`]),
    );
    const document = network([
      ...fillers,
      rule({ node: S3 }, { node: S1 }, ["22/tcp", "5432/tcp"]),
    ]);
    const moved = movedRules(document, S1, S2, [5432]);
    expect(moved).toMatchObject({
      document: null,
      changed: [],
      kept: [],
      tooMany: true,
    });
    expect(CROWDED).toBe(
      "Connections would hold more than 64 rules, so no rule changes; change them in Connections.",
    );
    expect(movedRules(network([]), S1, S2, [5432]).tooMany).toBe(false);
  });

  it("keeps an all-ports rule to the source and leaves a group rule alone", () => {
    const everything = rule({ node: S3 }, { node: S1 }, "all");
    const group = rule({ node: S3 }, { group: "servers" }, ["5432/tcp"]);
    const document = network([ALL_LAPTOPS_TO_ALL_SERVERS, everything, group]);
    const moved = movedRules(document, S1, S2, [5432]);
    expect(moved.kept).toEqual([everything]);
    expect(moved.document?.allow).toEqual([
      ALL_LAPTOPS_TO_ALL_SERVERS,
      everything,
      group,
      S1_TO_S2_OWN,
    ]);
    expect(keptLine(everything, namesOf(document), "server-1")).toBe(
      "server-3 may reach every port on server-1; this rule stays as it is.",
    );
  });

  it("names every consumer whose access moved, the source too", () => {
    const document = network([
      rule({ node: S2 }, { node: S1 }, ["5432/tcp"]),
      rule({ node: S3 }, { node: S1 }, ["5432/tcp", "5432/udp", "8080/tcp"]),
      rule({ group: "laptops" }, { node: S1 }, ["22/tcp"]),
    ]);
    const moved = movedRules(document, S1, S2, [5432, 8080]);
    expect(moved.consumers).toEqual([
      { from: "server-2", port: "5432" },
      { from: "server-3", port: "5432" },
      { from: "server-3", port: "8080" },
      { from: "server-1", port: "5432" },
      { from: "server-1", port: "8080" },
    ]);
    expect(
      consumerLine(
        moved.consumers[0]!,
        "10.88.37.11",
        "10.88.37.12",
        "server-1",
      ),
    ).toBe(
      "server-2 may still use 10.88.37.11:5432 in its settings; change it to 10.88.37.12.",
    );
    expect(
      consumerLine(
        moved.consumers[4]!,
        "10.88.37.11",
        "10.88.37.12",
        "server-1",
      ),
    ).toBe(
      "Other stacks on server-1 may still use 127.0.0.1:8080 or 10.88.37.11:8080; change them to 10.88.37.12.",
    );
  });

  it("has no document when nothing changes", () => {
    expect(movedRules(network([]), S1, S2, []).document).toBeNull();
    const done = network([
      S1_TO_S2_OWN,
      rule({ node: S3 }, { node: S1 }, ["22/tcp"]),
    ]);
    const moved = movedRules(done, S1, S2, [5432]);
    expect(moved.document).toBeNull();
    expect(moved.changed).toEqual([]);
  });

  it("drops a rule that the split would make equal to another", () => {
    const document = network([
      rule({ node: S3 }, { node: S1 }, ["22/tcp", "5432/tcp"]),
      rule({ node: S3 }, { node: S1 }, ["22/tcp"]),
    ]);
    expect(movedRules(document, S1, S2, [5432]).document?.allow).toEqual([
      rule({ node: S3 }, { node: S1 }, ["22/tcp"]),
      rule({ node: S3 }, { node: S2 }, ["5432/tcp"]),
      S1_TO_S2_OWN,
    ]);
  });

  it("says what was and what will be", () => {
    const document = network([rule({ node: S2 }, { node: S1 }, ["5432/tcp"])]);
    expect(ruleLines(document, movedRules(document, S1, S2, [5432]))).toEqual([
      "Was: server-2 can connect to server-1 on 5432/tcp.",
      "Now: server-1 can connect to server-2 on 5432/tcp, 5432/udp.",
    ]);
  });
});

const COMPOSE =
  "19325d3ea1f802414e7acd84b7604ad821ea005268ce0f48bb6e2093dc63e3bf";

const answer = (patch: Partial<MoveAnswer> = {}): MoveAnswer => ({
  bytes: 1_234_000_000,
  files: 340,
  compose: COMPOSE,
  text: "services:\n  db:\n    image: postgres:17\n",
  access: "contained",
  network: [5432],
  images: [
    {
      service: "db",
      reference: "postgres:17",
      digest: `docker.io/library/postgres@sha256:${"b".repeat(64)}`,
    },
  ],
  refusal: null,
  ...patch,
});

describe("the receive and move args", () => {
  afterEach(() => vi.restoreAllMocks());

  it("adds what was measured, one secret sealed to each server, and changes no prepared arg", async () => {
    vi.spyOn(crypto, "getRandomValues").mockImplementation(((
      array: Uint8Array,
    ) => array.fill(65)) as typeof crypto.getRandomValues);
    const source = await recipient();
    const target = await recipient();
    const prepared = {
      receive: { source: S1, address: "10.88.37.11" },
      move: { target: S2, address: "10.88.37.12" },
    };
    const measured = answer({ network: [5432, 8080] });
    const { receive, move } = await moveArgs(prepared, measured, {
      source: source.public,
      target: target.public,
    });
    expect(receive).toMatchObject({
      ...prepared.receive,
      access: "contained",
      network: "5432,8080",
      compose: COMPOSE,
      images: await imagesHash(measured.images),
    });
    expect(move).toMatchObject(prepared.move);
    expect(Object.keys(move).sort()).toEqual([
      "address",
      "secret",
      "target",
      "to",
    ]);
    expect(stackArgsValid("stack", "receive", receive)).toBe(true);
    expect(stackArgsValid("stack", "move", move)).toBe(true);
    expect(receive.to).not.toBe(move.to);
    expect((await open(target, receive.secret!)).text).toBe("A".repeat(32));
    expect((await open(source, move.secret!)).text).toBe("A".repeat(32));
    await expect(open(source, receive.secret!)).rejects.toThrow();
  });

  it("signs the hash of the compose text the owner reads, not the one the answer names", async () => {
    const source = await recipient();
    const target = await recipient();
    const { receive } = await moveArgs(
      {
        receive: { source: S1, address: "10.88.37.11" },
        move: { target: S2, address: "10.88.37.12" },
      },
      answer({ compose: "a".repeat(64) }),
      { source: source.public, target: target.public },
    );
    expect(receive.compose).toBe(COMPOSE);
  });
});

describe("the answer and its lines", () => {
  it("reads the sealed answer or refuses it", async () => {
    await expect(readAnswer(JSON.stringify(answer()))).resolves.toEqual(
      answer(),
    );
    await expect(readAnswer('{"bytes":1}')).rejects.toThrow(
      "The server's answer could not be read.",
    );
    await expect(readAnswer(null)).rejects.toThrow(
      "The server's answer could not be read.",
    );
  });

  it("refuses an answer whose compose hash is not the hash of its text", async () => {
    await expect(
      readAnswer(JSON.stringify(answer({ compose: "a".repeat(64) }))),
    ).rejects.toThrow("The server's answer could not be read.");
    await expect(
      readAnswer(
        JSON.stringify(answer({ text: "services:\n  db:\n    image: evil\n" })),
      ),
    ).rejects.toThrow("The server's answer could not be read.");
  });

  it("writes sizes as the agent does: decimal, kB, and never 1000.0", () => {
    expect(sizeText(0)).toBe("0 B");
    expect(sizeText(999)).toBe("999 B");
    expect(sizeText(1000)).toBe("1.0 kB");
    expect(sizeText(1_250)).toBe("1.2 kB");
    expect(sizeText(1_500)).toBe("1.5 kB");
    expect(sizeText(1_750)).toBe("1.8 kB");
    expect(sizeText(999_949)).toBe("999.9 kB");
    expect(sizeText(999_950)).toBe("1.0 MB");
    expect(sizeText(1_250_000)).toBe("1.2 MB");
    expect(sizeText(1_234_000_000)).toBe("1.2 GB");
    expect(sizeText(999_990_000)).toBe("1.0 GB");
  });

  it("names different processors, and stays quiet for one processor under two names", () => {
    const end = (name: string, arch: string) =>
      ({ name, arch }) as Pick<FleetNode, "name" | "arch">;
    expect(
      archLine("db", end("server-1", "amd64"), end("server-2", "arm64")),
    ).toBe(
      "server-1 is amd64 and server-2 is arm64. Each image runs in its arm64 build of the same release. Most data moves as it is; a database whose files belong to one processor will not start, and db then runs again on server-1.",
    );
    expect(
      archLine("db", end("server-1", "x86_64"), end("server-2", "amd64")),
    ).toBeNull();
    expect(
      archLine("db", end("server-1", "aarch64"), end("server-2", "arm64")),
    ).toBeNull();
  });

  it("asks Full in the sentence Create and Adopt use, naming the target", () => {
    expect(fullLine("db", "server-2")).toBe(
      "db runs with Full access: its containers can do anything as root on server-2.",
    );
  });
});

describe("starting the move", () => {
  const PASSKEY = "AAECAwQFBgcICQoLDA0ODw";

  afterEach(() => {
    vi.unstubAllGlobals();
    endSession();
  });

  async function ready() {
    vi.stubGlobal("location", { hostname: "kry.example.test" });
    const get = vi.fn(async () => {
      const authData = new Uint8Array(37);
      authData[32] = 0x05;
      return {
        id: PASSKEY,
        authenticatorAttachment: "platform",
        response: {
          authenticatorData: authData.buffer,
          clientDataJSON: new TextEncoder().encode("{}").buffer,
          signature: new Uint8Array([1]).buffer,
        },
      };
    });
    vi.stubGlobal("navigator", { credentials: { get } });
    const sent: { url: string; body: Record<string, unknown> }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit = {}) => {
        sent.push({ url, body: JSON.parse(String(init.body)) });
        return new Response(
          JSON.stringify({
            id: "m1",
            project: "db",
            source: S1,
            target: S2,
            state: "running",
            message: null,
            note: null,
          }),
          { status: 201 },
        );
      }),
    );
    const document = network([rule({ node: S2 }, { node: S1 }, ["5432/tcp"])]);
    const keys = await Promise.all(document.members.map(() => recipient()));
    document.members.forEach((one, index) => {
      one.sealKey = keys[index]!.public;
    });
    const end = (id: string, name: string, address: string): FleetNode =>
      ({
        id,
        name,
        kind: "server",
        online: true,
        address,
        arch: "amd64",
        trust: { version: 2, core: [PASSKEY], access: [PASSKEY] },
      }) as FleetNode;
    const nodes = document.members.map((one) =>
      end(one.node, one.name, one.address),
    );
    const measured = {
      prepared: {
        id: "m1",
        receive: { source: S1, address: "10.88.37.11" },
        move: { target: S2, address: "10.88.37.12" },
      },
      answer: answer(),
      document,
      hash: "q".repeat(43),
      moved: movedRules(document, S1, S2, [5432]),
    };
    return { get, sent, document, nodes, measured };
  }

  it("signs receive, move and the network document with one passkey prompt, then calls start", async () => {
    const { get, sent, document, nodes, measured } = await ready();
    const store = memoryStore();
    const started = await startMove(
      "db",
      measured,
      { source: nodes[0]!, target: nodes[1]!, nodes },
      {
        current: async () => ({ document, hash: "q".repeat(43) }),
        store,
        check: async () => true,
      },
    );
    expect(get).toHaveBeenCalledTimes(1);
    expect(sent.map((one) => one.url)).toEqual(["/api/moves/m1/start"]);
    const body = sent[0]!.body as {
      receive: Record<string, string>;
      move: Record<string, string>;
      document: { signed: string; change: string; detail: string | null };
    };
    const commandOf = (action: Record<string, string>) =>
      JSON.parse(
        new TextDecoder().decode(
          fromB64url(
            (JSON.parse(action.signed!) as { command: string }).command,
          ),
        ),
      ) as {
        nodeId: string;
        action: string;
        name: string;
        args: Record<string, string>;
      };
    expect(body.receive).toMatchObject({
      nodeId: S2,
      action: "receive",
      name: "db",
    });
    expect(body.move).toMatchObject({ nodeId: S1, action: "move", name: "db" });
    expect(commandOf(body.receive)).toMatchObject({
      nodeId: S2,
      action: "receive",
      args: { source: S1, address: "10.88.37.11", network: "5432" },
    });
    expect(commandOf(body.move).args).toMatchObject({
      target: S2,
      address: "10.88.37.12",
    });
    const grants = [body.receive, body.move, body.document].map(
      (one) =>
        (JSON.parse(one.signed!) as { grant: { grant: string } }).grant.grant,
    );
    expect(new Set(grants).size).toBe(1);
    const signed = JSON.parse(
      new TextDecoder().decode(
        fromB64url(
          (JSON.parse(body.document.signed) as { document: string }).document,
        ),
      ),
    ) as { version: number; parent: string; allow: NetworkRule[] };
    expect(signed).toMatchObject({ version: 5, parent: "q".repeat(43) });
    expect(signed.allow).toEqual(measured.moved.document!.allow);
    expect(body.document.change).toBe(
      "Move db from server-1 to server-2: its rules follow it.",
    );
    expect(started.ids).toEqual([body.receive.id, body.move.id]);
    expect(store.getItem("krynodes:network-anchor")).toContain('"version":4');
  });

  it("refuses a prepared move that does not match these servers before any passkey prompt", async () => {
    const { get, sent, document, nodes, measured } = await ready();
    const changes: ((prepared: typeof measured.prepared) => void)[] = [
      (prepared) => {
        prepared.receive.source = S3;
      },
      (prepared) => {
        prepared.move.target = S3;
      },
      (prepared) => {
        prepared.receive.address = "10.88.37.13";
      },
      (prepared) => {
        prepared.move.address = "10.88.37.11";
      },
    ];
    for (const change of changes) {
      const prepared = structuredClone(measured.prepared);
      change(prepared);
      await expect(
        startMove(
          "db",
          { ...measured, prepared },
          { source: nodes[0]!, target: nodes[1]!, nodes },
          {
            current: async () => ({ document, hash: "q".repeat(43) }),
            store: memoryStore(),
            check: async () => true,
          },
        ),
      ).rejects.toThrow(
        "The prepared move does not match these servers; measure it again.",
      );
    }
    expect(get).not.toHaveBeenCalled();
    expect(sent).toEqual([]);
  });

  it("refuses when Connections changed since Measure", async () => {
    const document = network([rule({ node: S2 }, { node: S1 }, ["5432/tcp"])]);
    const end = { id: S1, name: "server-1", trust: null } as FleetNode;
    await expect(
      startMove(
        "db",
        {
          prepared: { id: "m1", receive: {}, move: {} },
          answer: answer(),
          document,
          hash: "q".repeat(43),
          moved: movedRules(document, S1, S2, [5432]),
        },
        { source: end, target: end, nodes: [] },
        { current: async () => ({ document, hash: "r".repeat(43) }) },
      ),
    ).rejects.toThrow("Connections changed since Measure; measure it again.");
  });

  it("refuses when Connections changed since a Measure that found nothing to change", async () => {
    const document = network([]);
    const end = { id: S1, name: "server-1", trust: null } as FleetNode;
    const unchanged = movedRules(document, S1, S2, []);
    expect(unchanged.document).toBeNull();
    await expect(
      startMove(
        "db",
        {
          prepared: { id: "m1", receive: {}, move: {} },
          answer: answer({ network: [] }),
          document,
          hash: "q".repeat(43),
          moved: unchanged,
        },
        { source: end, target: end, nodes: [] },
        { current: async () => ({ document, hash: "r".repeat(43) }) },
      ),
    ).rejects.toThrow("Connections changed since Measure; measure it again.");
  });
});
