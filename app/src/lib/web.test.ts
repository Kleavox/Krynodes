import { QueryClient } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "./http";
import { queryKeys } from "./query-client";
import { emailList, nameOf, prepareAddress, type AddressRequest } from "./web";

const TUNNEL = "0f8fad5b-d9cb-469f-a165-70867728950e";
const AUD = "a".repeat(64);

const request: AddressRequest = {
  nodeId: "11111111-1111-4111-8111-111111111111",
  project: "web",
  service: "app",
  port: 8080,
  mode: "allow",
  name: "web",
  emails: "owner@example.test",
};

const args = (patch: Record<string, string> = {}) => ({
  project: "web",
  service: "app",
  port: "8080",
  tunnel: TUNNEL,
  account: "b".repeat(32),
  credentials: "c3RhbmQtaW4",
  mode: "allow",
  team: "example",
  emails: "owner@example.test",
  aud: AUD,
  ...patch,
});

function answer(body: unknown, status = 200) {
  const fetched = vi.fn(
    async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      }),
  );
  vi.stubGlobal("fetch", fetched);
  return fetched;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the web address list", () => {
  it("is refreshed under its own key", () => {
    const client = new QueryClient();
    client.setQueryData(queryKeys.web, { setUp: false });
    expect(queryKeys.web).toEqual(["web"]);
    expect(client.getQueryData(["web"])).toEqual({ setUp: false });
  });
});

describe("the emails field", () => {
  it("turns one email per line into the list that is signed", () => {
    expect(emailList("Owner@Example.test\n  friend@example.test \n\n")).toBe(
      "owner@example.test,friend@example.test",
    );
    expect(emailList("owner@example.test")).toBe("owner@example.test");
  });

  it("refuses an empty field, a bad email, a repeat and more than 16", () => {
    expect(emailList("")).toBeNull();
    expect(emailList("\n \n")).toBeNull();
    expect(emailList("owner@example.test\nnot-an-email")).toBeNull();
    expect(emailList("owner@example.test\nOWNER@example.test")).toBeNull();
    const many = Array.from({ length: 17 }, (_, i) => `u${i}@example.test`);
    expect(emailList(many.join("\n"))).toBeNull();
    expect(emailList(many.slice(0, 16).join("\n"))).not.toBeNull();
  });
});

describe("the name of a hostname", () => {
  it("is what stands before the server and the zone", () => {
    expect(
      nameOf("web-server-1.example.test", "server-1", "example.test"),
    ).toBe("web");
    expect(
      nameOf("a-b-server-1.example.test", "server-1", "example.test"),
    ).toBe("a-b");
    expect(nameOf("other.example.test", "server-1", "example.test")).toBe(
      "other.example.test",
    );
  });
});

describe("prepareAddress", () => {
  it("posts what was asked and returns the Worker's args as they came", async () => {
    const fetched = answer({
      hostname: "web-server-1.example.test",
      args: args(),
    });
    const prepared = await prepareAddress(request);
    expect(fetched).toHaveBeenCalledOnce();
    const [url, init] = fetched.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/web/addresses");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual(request);
    expect(prepared).toEqual({
      hostname: "web-server-1.example.test",
      args: args(),
    });
  });

  it("shows a refusal as the Worker sent it", async () => {
    answer(
      {
        code: "BUSY",
        message:
          "Wait for the last change to web-server-1.example.test to finish.",
      },
      409,
    );
    const error = await prepareAddress(request).catch((one: unknown) => one);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).message).toBe(
      "Wait for the last change to web-server-1.example.test to finish.",
    );
    expect((error as ApiError).code).toBe("BUSY");
  });

  it("refuses an answer that is not what was asked, so nothing is signed", async () => {
    const patches: Record<string, string>[] = [
      { emails: "owner@example.test,other@example.test" },
      { mode: "everyone" },
      { service: "db" },
      { port: "9090" },
      { project: "other" },
    ];
    for (const patch of patches) {
      answer({ hostname: "web-server-1.example.test", args: args(patch) });
      await expect(prepareAddress(request)).rejects.toThrow(
        "The answer does not match what was asked. Nothing was signed.",
      );
    }
  });

  it("refuses args the server would refuse", async () => {
    answer({
      hostname: "web-server-1.example.test",
      args: args({ credentials: "not valid!" }),
    });
    await expect(prepareAddress(request)).rejects.toThrow(
      "The answer does not match what was asked. Nothing was signed.",
    );
  });

  it("asks for an everyone address without emails and takes none back", async () => {
    const asked: AddressRequest = {
      nodeId: request.nodeId,
      project: "web",
      service: "app",
      port: 8080,
      mode: "everyone",
      name: "web",
    };
    const open = {
      project: "web",
      service: "app",
      port: "8080",
      tunnel: TUNNEL,
      account: "b".repeat(32),
      credentials: "c3RhbmQtaW4",
      mode: "everyone",
    };
    answer({ hostname: "web-server-1.example.test", args: open });
    await expect(prepareAddress(asked)).resolves.toMatchObject({ args: open });
    answer({
      hostname: "web-server-1.example.test",
      args: { ...open, emails: "owner@example.test" },
    });
    await expect(prepareAddress(asked)).rejects.toThrow("Nothing was signed.");
  });
});
