import type { MoveAnswer, NetworkRule } from "@krynodes/protocol";
import { QueryClient } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/http";
import { CROWDED, movedRules, type Measured } from "@/lib/move";
import { fromB64url } from "@/lib/passkeys";
import { network, S1, S2, S3 } from "@/lib/rules-test-utils";
import { pinnedNode, sealFromNode } from "@/lib/seal-test-utils";
import { endSession } from "@/lib/sign";
import type { FleetNode, MoveView, StackNode } from "@/types";

import {
  addLine,
  afterFailure,
  cancelShown,
  measureMove,
  MovePick,
  MoveReview,
  moveOffer,
  progressIds,
  targetsFor,
} from "./move-dialog";

const server = (id: string, name: string, patch: Partial<FleetNode> = {}) =>
  ({
    id,
    name,
    hostname: null,
    os: "Debian 13",
    arch: "amd64",
    version: "0.7.97",
    online: true,
    lastSeenAt: null,
    trust: { version: 2, core: ["k"], access: ["k"] },
    update: null,
    kind: "server",
    address: `10.88.37.${id === S1 ? 11 : id === S2 ? 12 : 13}`,
    via: null,
    ms: null,
    request: null,
    ...patch,
  }) as FleetNode;

const entry = (nodeId: string, docker: StackNode["docker"] = "ready") =>
  ({ nodeId, docker }) as StackNode;

const answer = (patch: Partial<MoveAnswer> = {}): MoveAnswer => ({
  bytes: 1_234_000_000,
  files: 340,
  compose: "19325d3ea1f802414e7acd84b7604ad821ea005268ce0f48bb6e2093dc63e3bf",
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

const measured = (patch: Partial<MoveAnswer> = {}): Measured => {
  const document = network([
    { from: { node: S2 }, to: { node: S1 }, ports: ["5432/tcp"] },
    { from: { node: S3 }, to: { node: S1 }, ports: "all" },
  ] satisfies NetworkRule[]);
  const read = answer(patch);
  return {
    prepared: {
      id: "m1",
      receive: {
        source: S1,
        address: "10.88.37.11",
        addresses: `db-server-1.example.test|everyone|db|8080|-,admin-server-1.example.test|allow|db|8081|${"c".repeat(64)}`,
        team: "example",
      },
      move: { target: S2, address: "10.88.37.12" },
    },
    answer: read,
    document,
    hash: "q".repeat(43),
    moved: movedRules(document, S1, S2, read.network),
  };
};

const review = (shown: Measured, ticked = false) =>
  renderToStaticMarkup(
    <MoveReview
      project="db"
      source={server(S1, "server-1")}
      target={server(S2, "server-2")}
      measured={shown}
      ticked={ticked}
      onTick={() => undefined}
    />,
  );

const text = (html: string) =>
  html
    .replace(/<[^>]+>/gu, " ")
    .replace(/&#x27;/gu, "'")
    .replace(/\s+/gu, " ");

describe("the target", () => {
  it("lists only network servers that are online, with Docker, other than the source", () => {
    const fleet = [
      server(S1, "server-1"),
      server(S2, "server-2"),
      server(S3, "server-3", { online: false }),
      server("44444444-4444-4444-8444-444444444444", "laptop-1", {
        kind: "laptop",
      }),
      server("55555555-5555-4555-8555-555555555555", "server-5", {
        address: null,
      }),
      server("66666666-6666-4666-8666-666666666666", "server-6"),
    ];
    const servers = [
      entry(S1),
      entry(S2),
      entry(S3),
      entry("44444444-4444-4444-8444-444444444444"),
      entry("55555555-5555-4555-8555-555555555555"),
      entry("66666666-6666-4666-8666-666666666666", "missing"),
    ];
    expect(
      targetsFor(fleet[0]!, fleet, servers).map((one) => one.name),
    ).toEqual(["server-2"]);
  });
});

describe("what the owner sees before Move", () => {
  it("shows the size, the access, the compose file collapsed, the images, the addresses and the rules", () => {
    const html = review(measured());
    const shown = text(html);
    expect(shown).toContain("1.2 GB in 340 files");
    expect(shown).toContain("Contained");
    expect(html).toMatch(
      /<details[^>]*><summary[^>]*>Compose File<\/summary>/u,
    );
    expect(html).not.toMatch(/<details[^>]*open/u);
    expect(shown).toContain("db: postgres:17");
    expect(html).toContain(
      `title="docker.io/library/postgres@sha256:${"b".repeat(64)}"`,
    );
    expect(shown).toContain(
      "db-server-1.example.test: db port 8080. Anyone can open it.",
    );
    expect(shown).toContain(
      "admin-server-1.example.test: db port 8081. Only the people it lets in now, through the Access team example.",
    );
    expect(shown).toContain(
      "Was: server-2 can connect to server-1 on 5432/tcp.",
    );
    expect(shown).toContain(
      "server-3 may reach every port on server-1; this rule stays as it is.",
    );
    expect(shown).toContain(
      "server-2 may still use 10.88.37.11:5432 in its settings; change it to 10.88.37.12.",
    );
  });

  it("says when Connections would hold more than 64 rules", () => {
    const shown = measured();
    const crowded = {
      ...shown,
      moved: { ...shown.moved, document: null, changed: [], tooMany: true },
    };
    expect(text(review(crowded))).toContain(CROWDED);
    expect(text(review(shown))).not.toContain(CROWDED);
  });

  it("shows a refusal and does not offer Move", () => {
    const refused = measured({
      refusal: "db keeps data in an anonymous volume, so it cannot move.",
    });
    expect(text(review(refused))).toContain(
      "db keeps data in an anonymous volume, so it cannot move.",
    );
    expect(moveOffer(refused.answer, true)).toBe("none");
    expect(moveOffer(measured().answer, false)).toBe("ready");
  });

  it("asks for Full to be ticked first", () => {
    const full = measured({ access: "full" });
    const sentence =
      "db runs with Full access: its containers can do anything as root on server-2.";
    expect(text(review(full))).toContain(sentence);
    expect(review(full)).toMatch(/<input type="checkbox"(?![^>]*checked)/u);
    expect(review(full, true)).toMatch(/<input type="checkbox"[^>]*checked/u);
    expect(moveOffer(full.answer, false)).toBe("blocked");
    expect(moveOffer(full.answer, true)).toBe("ready");
    expect(text(review(measured()))).not.toContain("runs with Full access");
    expect(
      text(review({ ...full, answer: { ...full.answer, refusal: "No." } })),
    ).not.toContain("runs with Full access");
  });
});

describe("while it runs", () => {
  const view = (patch: Partial<MoveView> = {}): MoveView => ({
    id: "m1",
    project: "db",
    source: S1,
    target: S2,
    state: "running",
    message: null,
    note: null,
    receiveId: "r1",
    moveId: "v1",
    ...patch,
  });

  it("offers Cancel only before Stopping", () => {
    expect(cancelShown(view(), ["Copying 1.0 GB of 1.2 GB"])).toBe(true);
    expect(cancelShown(view(), ["Copying 1.2 GB of 1.2 GB", "Stopping"])).toBe(
      false,
    );
    expect(cancelShown(view({ state: "done" }), [])).toBe(false);
  });

  it("a reopened move listens to the progress of its own two commands", () => {
    expect(progressIds(view())).toEqual(["r1", "v1"]);
    expect(progressIds(view({ receiveId: null, moveId: null }))).toEqual([]);
    expect(progressIds(undefined)).toEqual([]);
  });

  it("keeps one copying line", () => {
    let lines: string[] = [];
    for (const line of [
      "Copying 1 B of 2 B",
      "Copying 2 B of 2 B",
      "Stopping",
      "Checking changes",
      "Copying changes",
      "Checking",
    ]) {
      lines = addLine(lines, line);
    }
    expect(lines).toEqual([
      "Copying 2 B of 2 B",
      "Stopping",
      "Checking changes",
      "Copying changes",
      "Checking",
    ]);
  });
});

describe("the dialog's steps", () => {
  const PASSKEY = "AAECAwQFBgcICQoLDA0ODw";
  const source = server(S1, "server-1", {
    trust: { version: 2, core: [PASSKEY], access: [PASSKEY] },
  });
  const target = server(S2, "server-2");

  afterEach(() => {
    vi.unstubAllGlobals();
    endSession();
  });

  const pick = (state: { measured: Measured | null; error: string | null }) =>
    renderToStaticMarkup(
      <MovePick
        project="db"
        source={source}
        targets={[target]}
        targetId={S2}
        onTarget={() => undefined}
        measured={state.measured}
        ticked={false}
        onTick={() => undefined}
        error={state.error}
        busy={null}
        onClose={() => undefined}
        onMeasure={() => undefined}
        onMove={() => undefined}
      />,
    );

  const button = (html: string, label: string) =>
    html.match(new RegExp(`<button[^>]*>${label}</button>`, "u"))?.[0];

  async function measuring(output: (to: string) => Promise<string>) {
    const pinned = await pinnedNode();
    vi.stubGlobal("location", { hostname: "kry.example.test" });
    vi.stubGlobal("navigator", {
      credentials: {
        get: vi.fn(async () => {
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
        }),
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit = {}) => {
        const body = JSON.parse(String(init.body)) as Record<string, string>;
        if (url === "/api/moves") {
          return new Response(
            JSON.stringify({
              id: "m1",
              receive: { source: S1, address: "10.88.37.11" },
              move: { target: S2, address: "10.88.37.12" },
            }),
            { status: 201 },
          );
        }
        const command = JSON.parse(
          new TextDecoder().decode(
            fromB64url(
              (JSON.parse(body.signed!) as { command: string }).command,
            ),
          ),
        ) as { args: { to: string } };
        return new Response(
          JSON.stringify({
            id: body.id,
            nodeId: S1,
            kind: "stack",
            name: "db",
            action: "measure",
            title: "Measure db",
            status: "done",
            message: "The size of db.",
            output: await sealFromNode(
              pinned.key,
              command.args.to,
              await output(command.args.to),
            ),
            createdAt: "2026-12-01T10:00:00.000Z",
            finishedAt: "2026-12-01T10:00:01.000Z",
          }),
          { status: 201 },
        );
      }),
    );
    return measureMove(
      new QueryClient(),
      source,
      target,
      "db",
      new AbortController().signal,
      pinned.deps,
    );
  }

  it("a refused Measure shows its sentence and offers no Move", async () => {
    const sentence = "db keeps data in an anonymous volume, so it cannot move.";
    const shown = await measuring(async () =>
      JSON.stringify(answer({ refusal: sentence })),
    );
    expect(shown.answer.refusal).toBe(sentence);
    const html = pick({ measured: shown, error: null });
    expect(text(html)).toContain(sentence);
    expect(button(html, "Move")).toBeUndefined();
    expect(button(html, "Measure")).not.toContain('disabled=""');
    expect(
      button(
        pick({
          measured: await measuring(async () => JSON.stringify(answer())),
          error: null,
        }),
        "Move",
      ),
    ).toBeDefined();
  });

  it("an answer that does not parse offers no Move", async () => {
    let cause: unknown;
    await measuring(async () => '{"bytes":"many"}').catch((error: unknown) => {
      cause = error;
    });
    const state = afterFailure(null, cause);
    expect(state).toEqual({
      measured: null,
      error: "The server's answer could not be read.",
    });
    const html = pick(state);
    expect(text(html)).toContain("The server's answer could not be read.");
    expect(button(html, "Move")).toBeUndefined();
  });

  it("an answer whose compose hash is not its text's is refused and offers no Move", async () => {
    let cause: unknown;
    await measuring(async () =>
      JSON.stringify(answer({ compose: "a".repeat(64) })),
    ).catch((error: unknown) => {
      cause = error;
    });
    const state = afterFailure(null, cause);
    expect(state).toEqual({
      measured: null,
      error: "The server's answer could not be read.",
    });
    expect(button(pick(state), "Move")).toBeUndefined();
  });

  it("a STALE answer drops the measurement and offers Measure again", () => {
    const stale = new ApiError(
      "This move was prepared too long ago; measure it again.",
      409,
      "STALE",
    );
    const state = afterFailure(measured(), stale);
    expect(state.measured).toBeNull();
    const html = pick(state);
    expect(text(html)).toContain(
      "This move was prepared too long ago; measure it again.",
    );
    expect(button(html, "Move")).toBeUndefined();
    expect(button(html, "Measure")).toBeDefined();
    expect(button(html, "Measure")).not.toContain('disabled=""');
    const other = afterFailure(
      measured(),
      new ApiError("server-2 is offline.", 409, "OFFLINE"),
    );
    expect(other.measured).not.toBeNull();
    expect(button(pick(other), "Move")).toBeDefined();
  });
});
