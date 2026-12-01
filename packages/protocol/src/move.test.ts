import { describe, expect, it } from "vitest";

import fixture from "./fixtures/move-args.json";
import imagesFixture from "./fixtures/move-images.json";
import { imagesHash, MOVE_ANSWER, MOVE_PORT, parseMoveAddresses } from "./move";
import { STACK_ACTIONS, stackArgsValid } from "./stacks";

const NEW_ACTIONS = ["measure", "move", "receive", "cancel"];
const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const valid = (action: string, args: unknown) =>
  stackArgsValid("stack", action, args);

const omit = (args: Record<string, unknown>, key: string) =>
  Object.fromEntries(Object.entries(args).filter(([name]) => name !== key));

const receiving = fixture.valid.find(({ args }) => "team" in args)!
  .args as Record<string, unknown>;

describe("the arguments of a move command", () => {
  it("holds a fixture of both kinds, each with its reason", () => {
    expect(fixture.valid.length).toBeGreaterThan(10);
    expect(fixture.invalid.length).toBeGreaterThan(50);
    expect(fixture.invalid.every(({ why }) => why.length > 0)).toBe(true);
    expect(fixture.valid.every((entry) => entry.kind === "stack")).toBe(true);
  });

  it("names measure, move, receive and cancel, each with a valid entry", () => {
    for (const action of NEW_ACTIONS) {
      expect(STACK_ACTIONS.stack).toContain(action);
      expect(
        fixture.valid.some((entry) => entry.action === action),
        action,
      ).toBe(true);
    }
  });

  it.each(fixture.valid)("takes $action %#", ({ kind, action, args }) => {
    expect(stackArgsValid(kind as "stack", action, args)).toBe(true);
  });

  it.each(fixture.invalid)(
    "refuses $action with $why",
    ({ kind, action, args }) => {
      expect(stackArgsValid(kind as "stack", action, args)).toBe(false);
    },
  );

  it("refuses a path key on every valid entry", () => {
    for (const entry of fixture.valid) {
      expect(
        valid(entry.action, { ...entry.args, path: "/" }),
        entry.action,
      ).toBe(false);
    }
  });

  it("refuses a value that is not a string, one key at a time", () => {
    for (const entry of fixture.valid) {
      for (const key of Object.keys(entry.args)) {
        for (const value of [1, null, ["x"]]) {
          expect(
            valid(entry.action, { ...entry.args, [key]: value }),
            `${entry.action}/${key}`,
          ).toBe(false);
        }
      }
    }
  });

  it("needs every key of a measure, a cancel and a move", () => {
    for (const entry of fixture.valid) {
      if (entry.action === "receive") continue;
      const args: Record<string, unknown> = entry.args;
      for (const key of Object.keys(args)) {
        expect(
          valid(entry.action, omit(args, key)),
          `${entry.action}/${key}`,
        ).toBe(false);
      }
    }
  });

  it("needs every key of a receive but the web ones, which come together", () => {
    const web = ["addresses", "tunnel", "account", "credentials", "team"];
    const plain = web.reduce(omit, receiving);
    for (const key of Object.keys(plain)) {
      expect(valid("receive", omit(receiving, key)), key).toBe(false);
    }
    expect(valid("receive", plain)).toBe(true);
    for (const key of web) {
      expect(valid("receive", { ...plain, [key]: receiving[key] }), key).toBe(
        false,
      );
    }
  });

  it("asks for a team exactly when an address is allow", () => {
    const everyone = {
      ...receiving,
      addresses: "blog-server-2.example.test|everyone|web|80|-",
    };
    expect(valid("receive", receiving)).toBe(true);
    expect(valid("receive", omit(receiving, "team"))).toBe(false);
    expect(valid("receive", everyone)).toBe(false);
    expect(valid("receive", omit(everyone, "team"))).toBe(true);
  });

  it("takes a plain object with no prototype and refuses a key of the prototype", () => {
    const move = fixture.valid.find(({ action }) => action === "move")!.args;
    expect(valid("move", Object.assign(Object.create(null), move))).toBe(true);
    expect(valid("move", { ...move, constructor: "x" })).toBe(false);
    expect(valid("move", JSON.parse(`{"__proto__":"x"}`) as unknown)).toBe(
      false,
    );
    expect(valid("receive", new Map())).toBe(false);
  });
});

describe("the addresses of a receive", () => {
  it("reads one address with its port as a number", () => {
    expect(
      parseMoveAddresses("blog-server-1.example.test|everyone|web|80|-"),
    ).toEqual([
      {
        hostname: "blog-server-1.example.test",
        mode: "everyone",
        service: "web",
        port: 80,
        aud: "-",
      },
    ]);
  });

  it("reads every entry in order and keeps the aud of an allow one", () => {
    const list = parseMoveAddresses(
      `a.example.test|everyone|web|80|-,b.example.test|allow|app.1|65535|${hash}`,
    );
    expect(list).toHaveLength(2);
    expect(list?.[0]?.hostname).toBe("a.example.test");
    expect(list?.[1]).toEqual({
      hostname: "b.example.test",
      mode: "allow",
      service: "app.1",
      port: 65535,
      aud: hash,
    });
  });

  it("takes 1 to 16 entries and refuses a duplicate hostname", () => {
    const entry = (n: number) => `a${n}.example.test|everyone|web|80|-`;
    const list = (count: number) =>
      Array.from({ length: count }, (_, n) => entry(n)).join(",");
    expect(parseMoveAddresses(list(16))).toHaveLength(16);
    expect(parseMoveAddresses(list(17))).toBeNull();
    expect(parseMoveAddresses("")).toBeNull();
    expect(parseMoveAddresses(`${entry(1)},${entry(1)}`)).toBeNull();
  });

  it("refuses an aud that does not fit its mode", () => {
    expect(
      parseMoveAddresses(`a.example.test|everyone|web|80|${hash}`),
    ).toBeNull();
    expect(parseMoveAddresses("a.example.test|allow|web|80|-")).toBeNull();
    expect(
      parseMoveAddresses(`a.example.test|allow|web|80|${hash.toUpperCase()}`),
    ).toBeNull();
  });

  it("refuses a hostname that is not a lowercase DNS name of 253 characters", () => {
    const entry = (host: string) => `${host}|everyone|web|80|-`;
    const long = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    expect(long).toHaveLength(253);
    expect(parseMoveAddresses(entry(long))).not.toBeNull();
    expect(parseMoveAddresses(entry(`${long}e`))).toBeNull();
    for (const host of [
      "blog",
      "Blog.example.test",
      "bl_og.example.test",
      "",
    ]) {
      expect(parseMoveAddresses(entry(host)), host).toBeNull();
    }
  });
});

describe("the answer of a measure", () => {
  const answer = {
    bytes: 1234567,
    files: 89,
    compose: hash,
    text: "services:\n  app:\n    image: nginx:1.27\n",
    access: "contained",
    network: [80, 443],
    images: [
      {
        service: "app",
        reference: "nginx:1.27",
        digest: `nginx@sha256:${hash}`,
      },
    ],
    refusal: null,
  };
  const image = answer.images[0]!;
  const images = (...list: unknown[]) =>
    MOVE_ANSWER.safeParse({ ...answer, images: list }).success;

  it("names the port both servers meet on", () => {
    expect(MOVE_PORT).toBe(20250);
  });

  it("takes a refusal or none", () => {
    expect(MOVE_ANSWER.safeParse(answer).success).toBe(true);
    expect(
      MOVE_ANSWER.safeParse({
        ...answer,
        refusal: "web has an anonymous volume.",
      }).success,
    ).toBe(true);
    expect(MOVE_ANSWER.safeParse({ ...answer, refusal: "" }).success).toBe(
      false,
    );
    expect(MOVE_ANSWER.safeParse(omit(answer, "refusal")).success).toBe(false);
  });

  it("refuses a key it does not know, a bad digest and a bad port", () => {
    for (const bad of [
      { ...answer, extra: 1 },
      { ...answer, compose: hash.toUpperCase() },
      { ...answer, compose: hash.slice(1) },
      { ...answer, access: "root" },
      { ...answer, network: [0] },
      { ...answer, network: [65536] },
      { ...answer, network: [80.5] },
      { ...answer, bytes: -1 },
      { ...answer, files: 1.5 },
    ]) {
      expect(MOVE_ANSWER.safeParse(bad).success).toBe(false);
    }
  });

  it("holds the compose text to 32768 bytes, not characters", () => {
    const text = (value: string) =>
      MOVE_ANSWER.safeParse({ ...answer, text: value });
    expect(text("a".repeat(32768)).success).toBe(true);
    expect(text("a".repeat(32769)).success).toBe(false);
    expect(text("é".repeat(16384)).success).toBe(true);
    expect(text("é".repeat(16385)).success).toBe(false);
  });

  it("needs the images and takes none on a refusal", () => {
    expect(MOVE_ANSWER.safeParse(omit(answer, "images")).success).toBe(false);
    expect(images()).toBe(true);
    expect(images(...Array.from({ length: 64 }, () => image))).toBe(true);
    expect(images(...Array.from({ length: 65 }, () => image))).toBe(false);
  });

  it("holds each image to a service, a plain reference and a repo digest", () => {
    const one = (change: Record<string, unknown>) =>
      images({ ...image, ...change });
    expect(one({ service: "db.1_x-y" })).toBe(true);
    expect(one({ reference: "a".repeat(512) })).toBe(true);
    expect(
      one({ digest: `${"r".repeat(255)}@sha256:${hash}`, reference: "r" }),
    ).toBe(true);
    for (const bad of [
      { service: "" },
      { service: "a b" },
      { service: "a".repeat(129) },
      { reference: "" },
      { reference: "a".repeat(513) },
      { reference: "nginx 1.27" },
      { reference: "nginx:1.27\n" },
      { reference: "nginx:1.27\t" },
      { reference: "nginx:é" },
      { reference: "nginx:\u0000" },
      { reference: "nginx:\u007f" },
      { digest: hash },
      { digest: `nginx@sha256:${hash.toUpperCase()}` },
      { digest: `nginx@sha256:${hash.slice(1)}` },
      { digest: `@sha256:${hash}` },
      { digest: `a@b@sha256:${hash}` },
      { digest: `ngi nx@sha256:${hash}` },
      { digest: `${"r".repeat(256)}@sha256:${hash}` },
      { digest: `nginx@sha512:${hash}` },
      { platform: "linux/amd64" },
    ]) {
      expect(one(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(images(omit(image, "digest"))).toBe(false);
  });
});

describe("the hash of the images the owner approves", () => {
  it.each(imagesFixture)(
    "agrees with the agent on $hash",
    async ({ images: list, hash: expected }) => {
      expect(await imagesHash(list)).toBe(expected);
    },
  );

  it("sorts by service in byte order before it hashes", async () => {
    const [list] = imagesFixture;
    expect(await imagesHash([...list!.images].reverse())).toBe(list!.hash);
    expect(await imagesHash(list!.images)).not.toBe(
      await imagesHash([{ ...list!.images[0]!, digest: `x@sha256:${hash}` }]),
    );
  });
});
