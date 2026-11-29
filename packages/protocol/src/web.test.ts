import { describe, expect, it } from "vitest";

import fixture from "./fixtures/web-args.json";
import {
  WEB_ACTIONS,
  WEB_MODES,
  webArgsValid,
  webEmails,
  webHostname,
  webPort,
} from "./web";

const open = fixture.valid.find(({ args }) => "emails" in args)!.args as Record<
  string,
  string
>;

describe("the arguments of a web command", () => {
  it("holds a fixture of both kinds", () => {
    expect(fixture.valid.length).toBeGreaterThan(5);
    expect(fixture.invalid.length).toBeGreaterThan(30);
    expect(fixture.invalid.every(({ why }) => why.length > 0)).toBe(true);
  });

  it("names exactly open and close, for allow and everyone", () => {
    expect(WEB_ACTIONS).toEqual(["open", "close"]);
    expect(WEB_MODES).toEqual(["allow", "everyone"]);
  });

  it.each(fixture.valid)("takes $action %#", ({ action, args }) => {
    expect(webArgsValid(action, args)).toBe(true);
  });

  it.each(fixture.invalid)("refuses $action with $why", ({ action, args }) => {
    expect(webArgsValid(action, args)).toBe(false);
  });

  it("refuses a path key whatever else the command carries", () => {
    for (const entry of fixture.valid) {
      expect(
        webArgsValid(entry.action, { ...entry.args, path: "/" }),
        entry.action,
      ).toBe(false);
    }
  });

  it("refuses a value that is not a string, one key at a time", () => {
    for (const key of Object.keys(open)) {
      expect(webArgsValid("open", { ...open, [key]: 1 }), key).toBe(false);
      expect(webArgsValid("open", { ...open, [key]: null }), key).toBe(false);
      expect(webArgsValid("open", { ...open, [key]: ["x"] }), key).toBe(false);
    }
  });

  it("refuses a key that names the prototype", () => {
    const named = JSON.parse(`{"__proto__":"x"}`) as unknown;
    expect(webArgsValid("close", named)).toBe(false);
    expect(webArgsValid("open", { ...open, constructor: "x" })).toBe(false);
  });

  it("refuses a class instance and takes a plain object with no prototype", () => {
    expect(webArgsValid("close", new Map())).toBe(false);
    expect(webArgsValid("close", Object.create(null))).toBe(true);
    expect(webArgsValid("open", Object.assign(Object.create(null), open))).toBe(
      true,
    );
  });
});

describe("the port of an address", () => {
  it("takes a whole port from 1 to 65535 and nothing else", () => {
    expect(["1", "8080", "65535"].map(webPort)).toEqual([1, 8080, 65535]);
    for (const bad of ["", "0", "65536", "08", "80.5", "abc", " 80", "-1"]) {
      expect(webPort(bad)).toBeNull();
    }
  });

  it("is the rule an open command's port follows", () => {
    for (const port of ["1", "65535", "0", "65536", "08"]) {
      expect(webArgsValid("open", { ...open, port })).toBe(
        webPort(port) !== null,
      );
    }
  });
});

describe("the emails of an allow address", () => {
  it("lowercases, trims and keeps the order", () => {
    expect(webEmails(" Owner@Example.test , second@example.test ")).toEqual([
      "owner@example.test",
      "second@example.test",
    ]);
    expect(webEmails("a@example.test")).toEqual(["a@example.test"]);
  });

  it("takes 1 to 16 addresses", () => {
    const list = (count: number) =>
      Array.from({ length: count }, (_, n) => `user${n}@example.test`);
    expect(webEmails(list(16).join(","))).toHaveLength(16);
    expect(webEmails(list(17).join(","))).toBeNull();
    expect(webEmails("")).toBeNull();
    expect(webEmails(" ")).toBeNull();
  });

  it("refuses a duplicate in any case, an empty entry and a bad address", () => {
    expect(webEmails("a@example.test,A@example.test")).toBeNull();
    expect(webEmails("a@example.test,,b@example.test")).toBeNull();
    expect(webEmails("a@example.test,")).toBeNull();
    expect(webEmails("a")).toBeNull();
    expect(webEmails("@example.test")).toBeNull();
    expect(webEmails("a@")).toBeNull();
    expect(webEmails("a b@example.test")).toBeNull();
    expect(webEmails("a@example.test;b@example.test")).toBeNull();
    expect(webEmails(`${"a".repeat(65)}@example.test`)).toBeNull();
    expect(webEmails(`${"a".repeat(64)}@example.test`)).not.toBeNull();
  });

  it("is what a signed command carries: only the lowercase, trimmed form", () => {
    const given = (emails: string) => webArgsValid("open", { ...open, emails });
    expect(given("a@example.test,b@example.test")).toBe(true);
    expect(given("A@example.test")).toBe(false);
    expect(given(" a@example.test")).toBe(false);
    expect(given("a@example.test ")).toBe(false);
    expect(given("a@example.test, b@example.test")).toBe(false);
  });
});

describe("the hostname of a web address", () => {
  it("joins the name and the server with a dash under the zone", () => {
    expect(webHostname("Blog", "Server 1", "example.test")).toBe(
      "blog-server-1.example.test",
    );
    expect(webHostname("blog", "server-1", "web.example.test")).toBe(
      "blog-server-1.web.example.test",
    );
    expect(webHostname("a", "", "example.test")).toBe("a-server.example.test");
  });

  it("takes a label of 63 characters and no more", () => {
    expect(webHostname("a".repeat(54), "server-1", "example.test")).toBe(
      `${"a".repeat(54)}-server-1.example.test`,
    );
    expect(
      webHostname("a".repeat(54), "server-1", "example.test")!.split(".")[0],
    ).toHaveLength(63);
    expect(webHostname("a".repeat(55), "server-1", "example.test")).toBeNull();
    expect(webHostname("a".repeat(64), "x", "example.test")).toBeNull();
  });

  it("refuses a name that makes the label break its rule", () => {
    expect(webHostname("-", "server-1", "example.test")).toBeNull();
    expect(webHostname("", "server-1", "example.test")).toBeNull();
    expect(webHostname("-blog", "server-1", "example.test")).toBeNull();
    expect(webHostname("my blog", "server-1", "example.test")).toBeNull();
    expect(webHostname("blog.app", "server-1", "example.test")).toBeNull();
    expect(webHostname("blog_app", "server-1", "example.test")).toBeNull();
    expect(webHostname("blög", "server-1", "example.test")).toBeNull();
  });

  it("refuses a zone that is not a DNS name", () => {
    for (const zone of [
      "",
      "example",
      "Example.test",
      "example..test",
      "-example.test",
      "example-.test",
      "example.test.",
      ".example.test",
      "exam ple.test",
      "exam_ple.test",
      `${"a".repeat(64)}.test`,
    ]) {
      expect(webHostname("blog", "server-1", zone), zone).toBeNull();
    }
  });

  it("never makes a name longer than DNS allows", () => {
    const zone = (last: number) =>
      [63, 63, 63, last].map((size, at) => "abcd"[at]!.repeat(size)).join(".") +
      ".test";
    expect(zone(43)).toHaveLength(240);
    expect(webHostname("blog", "server-1", zone(43))).toBeNull();
    expect(webHostname("blog", "server-1", zone(42))).toBe(
      `blog-server-1.${zone(42)}`,
    );
    expect(`blog-server-1.${zone(42)}`).toHaveLength(253);
  });
});
