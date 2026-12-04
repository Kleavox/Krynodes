import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ACCOUNT,
  cloudflareFake,
  DASHBOARD_AUD,
  ZONE,
} from "../test/cloudflare";
import { Cloudflare, TakenError } from "./cloudflare";

const setup = () => {
  const fake = cloudflareFake();
  return { fake, client: new Cloudflare(fake.token, fake.fetch) };
};

const record = (name: string, content: string, comment?: string) => ({
  type: "CNAME",
  name,
  content,
  proxied: true,
  ...(comment ? { comment } : {}),
});

const route = (call: { method: string; path: string }) =>
  `${call.method} ${call.path}`;

const failed = (promise: Promise<unknown>) =>
  promise.then(
    () => {
      throw new Error("expected a failure");
    },
    (error: Error) => error,
  );

const seedTunnel = (
  fake: ReturnType<typeof cloudflareFake>,
  id: string,
  name: string,
  config_src = "local",
) =>
  fake.tunnels.set(id, {
    id,
    name,
    config_src,
    secret: "Zm9yZWlnbi1zZWNyZXQ=",
    connections: 1,
    deleted: false,
  });

afterEach(() => {
  vi.useRealTimers();
});

describe("zone", () => {
  it("finds the zone and its account", async () => {
    const { client } = setup();
    expect(await client.zone(ZONE.name)).toEqual({
      id: ZONE.id,
      account: ACCOUNT,
    });
  });

  it("says plainly when the zone is not in the account", async () => {
    const { client } = setup();
    await expect(client.zone("other.test")).rejects.toThrow(
      "The zone other.test is not in this Cloudflare account.",
    );
  });
});

describe("tunnel", () => {
  it("creates a locally configured tunnel with a 32 byte secret", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    const made = fake.tunnels.get(id)!;
    expect(made.name).toBe("krynodes-server-1");
    expect(atob(made.secret)).toHaveLength(32);
    const sent = JSON.parse(fake.calls.at(-1)!.body) as Record<string, string>;
    expect(sent).toEqual({
      name: "krynodes-server-1",
      config_src: "local",
      tunnel_secret: made.secret,
    });
  });

  it("makes a different secret for each tunnel", async () => {
    const { fake, client } = setup();
    const first = await client.tunnel(ACCOUNT, "krynodes-server-1");
    const second = await client.tunnel(ACCOUNT, "krynodes-server-2");
    expect(fake.tunnels.get(first)!.secret).not.toBe(
      fake.tunnels.get(second)!.secret,
    );
  });

  it("finds the tunnel again instead of making a second one", async () => {
    const { fake, client } = setup();
    const first = await client.tunnel(ACCOUNT, "krynodes-server-1");
    expect(await client.tunnel(ACCOUNT, "krynodes-server-1")).toBe(first);
    expect(fake.tunnels.size).toBe(1);
  });

  it("picks the exact name among near matches", async () => {
    const { fake, client } = setup();
    seedTunnel(fake, "tunnel-a", "krynodes-server-10");
    seedTunnel(fake, "tunnel-b", "krynodes-server-1");
    expect(await client.tunnel(ACCOUNT, "krynodes-server-1")).toBe("tunnel-b");
    expect(fake.tunnels.size).toBe(2);
  });

  it("never reuses a tunnel managed in the Cloudflare dashboard", async () => {
    const { fake, client } = setup();
    seedTunnel(fake, "tunnel-r", "krynodes-server-1", "cloudflare");
    const error = await failed(client.tunnel(ACCOUNT, "krynodes-server-1"));
    expect(error.message).toBe(
      "The tunnel krynodes-server-1 is managed in the Cloudflare dashboard; delete it there first.",
    );
    expect(fake.calls.map((call) => call.method)).toEqual(["GET"]);
    expect(fake.tunnels.size).toBe(1);
  });

  it("does not reuse a deleted tunnel", async () => {
    const { fake, client } = setup();
    const first = await client.tunnel(ACCOUNT, "krynodes-server-1");
    await client.deleteTunnel(ACCOUNT, first);
    const second = await client.tunnel(ACCOUNT, "krynodes-server-1");
    expect(second).not.toBe(first);
    expect(fake.tunnels.get(second)!.deleted).toBe(false);
  });
});

describe("credentials", () => {
  it("returns the credentials file cloudflared reads", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    const text = await client.credentials(ACCOUNT, id);
    expect(JSON.parse(text)).toEqual({
      AccountTag: ACCOUNT,
      TunnelID: id,
      TunnelSecret: fake.tunnels.get(id)!.secret,
    });
    expect(text).toBe(
      `{"AccountTag":"${ACCOUNT}","TunnelID":"${id}","TunnelSecret":"${fake.tunnels.get(id)!.secret}"}`,
    );
  });

  it("rejects a token that belongs to another tunnel", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    fake.reply(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/token`,
      btoa(JSON.stringify({ a: ACCOUNT, t: "tunnel-other", s: "c2VjcmV0" })),
    );
    const error = await failed(client.credentials(ACCOUNT, id));
    expect(error.message).toBe(
      "Cloudflare returned a token for another tunnel.",
    );
    expect(error.message).not.toContain("c2VjcmV0");
    expect(error.message).not.toContain(fake.tunnels.get(id)!.secret);
  });

  it("rejects a token that belongs to another account", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    fake.reply(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/token`,
      btoa(JSON.stringify({ a: "acc-other", t: id, s: "c2VjcmV0" })),
    );
    const error = await failed(client.credentials(ACCOUNT, id));
    expect(error.message).toBe(
      "Cloudflare returned a token for another account.",
    );
    expect(error.message).not.toContain("c2VjcmV0");
  });

  it("rejects a token it cannot read", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    const key = `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/token`;
    const secret = fake.tunnels.get(id)!.secret;
    const unreadable = [
      "not base64 !",
      btoa("not json"),
      btoa("{}"),
      btoa(JSON.stringify({ a: ACCOUNT, t: id, s: "" })),
      btoa(JSON.stringify({ a: ACCOUNT, t: id, s: 7 })),
    ];
    for (const result of unreadable) {
      fake.reply(key, result);
      const error = await failed(client.credentials(ACCOUNT, id));
      expect(error.message).toBe(
        "Cloudflare returned a tunnel token that cannot be read.",
      );
      expect(error.message).not.toContain(secret);
      expect(error.message).not.toContain(result);
    }
  });

  it("never reads the token of a tunnel Krynodes did not make", async () => {
    const { fake, client } = setup();
    seedTunnel(fake, "foreign-1", "web-tunnel");
    const error = await failed(client.credentials(ACCOUNT, "foreign-1"));
    expect(error.message).toBe(
      "The tunnel foreign-1 was not made by Krynodes.",
    );
    expect(fake.calls.map(route)).toEqual([
      `GET /accounts/${ACCOUNT}/cfd_tunnel/foreign-1`,
    ]);
  });

  it("counts Cloudflare's zero time as not deleted", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    for (const deleted_at of ["0001-01-01T00:00:00Z", "", "not a date"]) {
      fake.reply(`GET /accounts/${ACCOUNT}/cfd_tunnel/${id}`, {
        id,
        name: "krynodes-server-1",
        config_src: "local",
        deleted_at,
      });
      expect(JSON.parse(await client.credentials(ACCOUNT, id)).TunnelID).toBe(
        id,
      );
    }
  });

  it("fails for a tunnel that is gone", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    await client.deleteTunnel(ACCOUNT, id);
    for (const gone of ["tunnel-missing", id]) {
      const error = await failed(client.credentials(ACCOUNT, gone));
      expect(error.message).toBe(
        `The tunnel ${gone} is not in this Cloudflare account.`,
      );
    }
    expect(fake.calls.map(route)).not.toContain(
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/token`,
    );
  });
});

describe("connectors", () => {
  it("counts the clients with a live connection, not those reconnecting", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    fake.calls.length = 0;
    fake.reply(`GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/connections`, [
      { id: "c1", conns: [{ id: "x1", is_pending_reconnect: false }] },
      {
        id: "c2",
        conns: [
          { id: "x2", is_pending_reconnect: true },
          { id: "x3", is_pending_reconnect: false },
        ],
      },
      { id: "c3", conns: [{ id: "x4", is_pending_reconnect: true }] },
      { id: "c4", conns: [] },
      { id: "c5" },
      { id: "c6", conns: [{ id: "x5" }] },
    ]);
    expect(await client.connectors(ACCOUNT, id)).toBe(3);
    expect(fake.calls.map(route)).toEqual([
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}`,
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}/connections`,
    ]);
  });

  it("counts nothing on a tunnel that is gone and refuses one Krynodes did not make", async () => {
    const { fake, client } = setup();
    expect(await client.connectors(ACCOUNT, "tunnel-missing")).toBe(0);
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    await client.deleteTunnel(ACCOUNT, id);
    expect(await client.connectors(ACCOUNT, id)).toBe(0);
    seedTunnel(fake, "foreign-1", "web-tunnel");
    fake.calls.length = 0;
    expect(
      (await failed(client.connectors(ACCOUNT, "foreign-1"))).message,
    ).toBe("The tunnel foreign-1 was not made by Krynodes.");
    expect(fake.calls.map((call) => call.method)).toEqual(["GET"]);
  });
});

describe("seen", () => {
  it("says whether a tunnel takes its rules from Cloudflare", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    expect(await client.seen(ACCOUNT, id)).toEqual({ remote: false });
    fake.tunnels.get(id)!.remote_config = true;
    expect(await client.seen(ACCOUNT, id)).toEqual({ remote: true });
    fake.tunnels.get(id)!.remote_config = false;
    fake.tunnels.get(id)!.config_src = "cloudflare";
    expect(await client.seen(ACCOUNT, id)).toEqual({ remote: true });
    expect(await client.seen(ACCOUNT, "tunnel-missing")).toBeNull();
  });
});

describe("deleteTunnel", () => {
  it("drops the connections first, then the tunnel", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    fake.tunnels.get(id)!.connections = 2;
    fake.calls.length = 0;
    await client.deleteTunnel(ACCOUNT, id);
    expect(fake.calls.map(route)).toEqual([
      `GET /accounts/${ACCOUNT}/cfd_tunnel/${id}`,
      `DELETE /accounts/${ACCOUNT}/cfd_tunnel/${id}/connections`,
      `DELETE /accounts/${ACCOUNT}/cfd_tunnel/${id}`,
    ]);
    expect(fake.tunnels.get(id)!.deleted).toBe(true);
  });

  it("counts a tunnel that is already gone as done", async () => {
    const { fake, client } = setup();
    await expect(
      client.deleteTunnel(ACCOUNT, "tunnel-missing"),
    ).resolves.toBeUndefined();
    expect(fake.calls.map(route)).toEqual([
      `GET /accounts/${ACCOUNT}/cfd_tunnel/tunnel-missing`,
    ]);
  });

  it("counts a tunnel that was deleted before as done", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    await client.deleteTunnel(ACCOUNT, id);
    fake.calls.length = 0;
    await expect(client.deleteTunnel(ACCOUNT, id)).resolves.toBeUndefined();
    expect(fake.calls.map((call) => call.method)).toEqual(["GET"]);
  });

  it("never deletes a tunnel Krynodes did not make", async () => {
    const { fake, client } = setup();
    seedTunnel(fake, "foreign-1", "web-tunnel");
    const error = await failed(client.deleteTunnel(ACCOUNT, "foreign-1"));
    expect(error.message).toBe(
      "The tunnel foreign-1 was not made by Krynodes.",
    );
    expect(fake.calls.map(route)).toEqual([
      `GET /accounts/${ACCOUNT}/cfd_tunnel/foreign-1`,
    ]);
    expect(fake.tunnels.get("foreign-1")).toMatchObject({
      deleted: false,
      connections: 1,
    });
  });

  it("still fails on any other refusal", async () => {
    const { fake, client } = setup();
    const id = await client.tunnel(ACCOUNT, "krynodes-server-1");
    fake.refuse(
      `DELETE /accounts/${ACCOUNT}/cfd_tunnel/${id}`,
      500,
      "Internal error",
    );
    const error = await failed(client.deleteTunnel(ACCOUNT, id));
    expect(error.message).toBe("Internal error");
  });
});

describe("point", () => {
  const host = `web-server-1.${ZONE.name}`;

  it("makes a proxied CNAME to the tunnel with the mark", async () => {
    const { fake, client } = setup();
    await client.point(ZONE.id, host, "tunnel-1");
    expect([...fake.records.values()]).toMatchObject([
      {
        type: "CNAME",
        name: host,
        content: "tunnel-1.cfargotunnel.com",
        proxied: true,
        comment: "krynodes",
      },
    ]);
  });

  it("leaves a record that already points there", async () => {
    const { fake, client } = setup();
    await client.point(ZONE.id, host, "tunnel-1");
    fake.calls.length = 0;
    await client.point(ZONE.id, host, "tunnel-1");
    expect(fake.calls.map(route)).toEqual([
      `GET /zones/${ZONE.id}/dns_records`,
    ]);
  });

  it("replaces a marked record that points elsewhere", async () => {
    const { fake, client } = setup();
    await client.point(ZONE.id, host, "tunnel-1");
    await client.point(ZONE.id, host, "tunnel-2");
    expect([...fake.records.values()]).toMatchObject([
      { name: host, content: "tunnel-2.cfargotunnel.com" },
    ]);
  });

  it("refuses a name someone else owns and leaves it alone", async () => {
    const { fake, client } = setup();
    fake.records.set("mine", {
      id: "mine",
      ...record(host, "elsewhere.example.test"),
    });
    const failed = client.point(ZONE.id, host, "tunnel-1");
    await expect(failed).rejects.toBeInstanceOf(TakenError);
    await expect(failed).rejects.toThrow(
      `${host} already exists in DNS; pick another name`,
    );
    expect([...fake.records.values()]).toEqual([
      {
        id: "mine",
        ...record(host, "elsewhere.example.test"),
      },
    ]);
    expect(fake.calls.map((call) => call.method)).toEqual(["GET"]);
  });

  it("refuses before touching a marked record that sits beside an unmarked one", async () => {
    const { fake, client } = setup();
    fake.records.set("ours", {
      id: "ours",
      ...record(host, "tunnel-0.cfargotunnel.com", "krynodes"),
    });
    fake.records.set("theirs", {
      id: "theirs",
      ...record(host, "elsewhere.example.test"),
    });
    await expect(
      client.point(ZONE.id, host, "tunnel-1"),
    ).rejects.toBeInstanceOf(TakenError);
    expect([...fake.records.keys()]).toEqual(["ours", "theirs"]);
  });
});

describe("taken", () => {
  const host = `web-server-1.${ZONE.name}`;

  it("is false for a free name", async () => {
    const { client } = setup();
    expect(await client.taken(ZONE.id, host)).toBe(false);
  });

  it("is true for a record Krynodes did not make", async () => {
    const { fake, client } = setup();
    fake.records.set("theirs", {
      id: "theirs",
      ...record(host, "elsewhere.example.test"),
    });
    expect(await client.taken(ZONE.id, host)).toBe(true);
  });

  it("is false for a record Krynodes made", async () => {
    const { client } = setup();
    await client.point(ZONE.id, host, "tunnel-1");
    expect(await client.taken(ZONE.id, host)).toBe(false);
  });
});

describe("unpoint", () => {
  const host = `web-server-1.${ZONE.name}`;

  it("deletes the record Krynodes made", async () => {
    const { fake, client } = setup();
    await client.point(ZONE.id, host, "tunnel-1");
    await client.unpoint(ZONE.id, host);
    expect(fake.records.size).toBe(0);
  });

  it("leaves a record Krynodes did not make", async () => {
    const { fake, client } = setup();
    fake.records.set("theirs", {
      id: "theirs",
      ...record(host, "elsewhere.example.test"),
    });
    await client.unpoint(ZONE.id, host);
    expect([...fake.records.keys()]).toEqual(["theirs"]);
    expect(fake.calls.map((call) => call.method)).not.toContain("DELETE");
  });

  it("does nothing for a name that is not there", async () => {
    const { client } = setup();
    await expect(client.unpoint(ZONE.id, host)).resolves.toBeUndefined();
  });
});

describe("guard", () => {
  const host = `web-server-1.${ZONE.name}`;
  const named = (fake: ReturnType<typeof cloudflareFake>, name: string) =>
    [...fake.apps.values()].filter((app) => app.name === name);

  it("copies the dashboard's login rules onto the new address", async () => {
    const { fake, client } = setup();
    const aud = await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    const [app] = named(fake, `krynodes ${host}`);
    expect(app).toMatchObject({
      name: `krynodes ${host}`,
      domain: host,
      type: "self_hosted",
      session_duration: "1h",
      allowed_idps: ["idp-1"],
      auto_redirect_to_identity: true,
      aud,
    });
    expect(aud).not.toBe(DASHBOARD_AUD);
  });

  it("reuses the dashboard's reusable policy by id", async () => {
    const { fake, client } = setup();
    await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    expect(named(fake, `krynodes ${host}`)[0]!.policies).toEqual([
      { id: "pol-1", precedence: 1 },
    ]);
  });

  it("copies the other policies by value, in order", async () => {
    const { fake, client } = setup();
    fake.apps.get("dash")!.policies = [
      { id: "pol-1", name: "Owner", decision: "allow", reusable: true },
      {
        id: "pol-2",
        name: "Staff",
        decision: "allow",
        include: [{ email: { email: "operator@example.test" } }],
        exclude: [],
        require: [{ everyone: {} }],
      },
    ];
    await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    expect(named(fake, `krynodes ${host}`)[0]!.policies).toEqual([
      { id: "pol-1", precedence: 1 },
      {
        name: "Staff",
        decision: "allow",
        include: [{ email: { email: "operator@example.test" } }],
        exclude: [],
        require: [{ everyone: {} }],
        precedence: 2,
      },
    ]);
  });

  it("run twice leaves one app and the same tag", async () => {
    const { fake, client } = setup();
    const first = await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    const second = await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    expect(second).toBe(first);
    expect(named(fake, `krynodes ${host}`)).toHaveLength(1);
    expect(fake.apps.size).toBe(2);
  });

  it("updates the app in place when the dashboard's rules change", async () => {
    const { fake, client } = setup();
    await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    const before = named(fake, `krynodes ${host}`)[0]!;
    fake.apps.get("dash")!.allowed_idps = ["idp-2"];
    await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    const after = named(fake, `krynodes ${host}`);
    expect(after).toHaveLength(1);
    expect(after[0]).toMatchObject({
      id: before.id,
      aud: before.aud,
      allowed_idps: ["idp-2"],
    });
  });

  it("deletes extra copies of the same app", async () => {
    const { fake, client } = setup();
    for (const id of ["copy-1", "copy-2", "copy-3"]) {
      fake.apps.set(id, {
        id,
        name: `krynodes ${host}`,
        domain: host,
        aud: `aud-${id}`,
      });
    }
    const aud = await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    expect([...fake.apps.keys()]).toEqual(["dash", "copy-1"]);
    expect(aud).toBe("aud-copy-1");
  });

  it("never touches the dashboard's own app, whatever it is called", async () => {
    const { fake, client } = setup();
    const dashboard = fake.apps.get("dash")!;
    dashboard.name = `krynodes ${host}`;
    const before = structuredClone(dashboard);
    const aud = await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    expect(fake.apps.get("dash")).toEqual(before);
    expect(fake.apps.size).toBe(2);
    expect(aud).not.toBe(DASHBOARD_AUD);
  });

  it("fails when the dashboard's application is not there", async () => {
    const { fake, client } = setup();
    await expect(client.guard(ACCOUNT, host, "aud-other")).rejects.toThrow(
      "The dashboard's Access application was not found.",
    );
    await expect(client.guard(ACCOUNT, host, "")).rejects.toThrow(
      "The dashboard's Access application was not found.",
    );
    expect(fake.apps.size).toBe(1);
  });

  it("fails when the dashboard has no policy to reuse", async () => {
    const { fake, client } = setup();
    fake.apps.get("dash")!.policies = [];
    await expect(client.guard(ACCOUNT, host, DASHBOARD_AUD)).rejects.toThrow(
      "The dashboard's Access application has no policy to reuse.",
    );
    expect(fake.apps.size).toBe(1);
  });
});

describe("unguard", () => {
  const host = `web-server-1.${ZONE.name}`;

  it("deletes only the app made for that address", async () => {
    const { fake, client } = setup();
    await client.guard(ACCOUNT, host, DASHBOARD_AUD);
    await client.guard(ACCOUNT, `web-server-2.${ZONE.name}`, DASHBOARD_AUD);
    await client.unguard(ACCOUNT, host);
    expect([...fake.apps.values()].map((app) => app.name)).toEqual([
      "Krynodes",
      `krynodes web-server-2.${ZONE.name}`,
    ]);
  });

  it("does nothing when there is no app", async () => {
    const { fake, client } = setup();
    await client.unguard(ACCOUNT, host);
    expect(fake.apps.size).toBe(1);
  });
});

describe("expires", () => {
  it("reads the token's expiry", async () => {
    const { fake, client } = setup();
    expect(await client.expires(ACCOUNT)).toBe("2027-10-05T00:00:00Z");
    expect(fake.calls.map(route)).toEqual(["GET /user/tokens/verify"]);
  });

  it("is null for a token that does not expire", async () => {
    const { fake, client } = setup();
    fake.expiresOn = undefined;
    expect(await client.expires()).toBeNull();
    fake.owner = "account";
    expect(await client.expires(ACCOUNT)).toBeNull();
  });

  it("asks the account when the token belongs to the account", async () => {
    const { fake, client } = setup();
    fake.owner = "account";
    expect(await client.expires(ACCOUNT)).toBe("2027-10-05T00:00:00Z");
    expect(fake.calls.map(route)).toEqual([
      "GET /user/tokens/verify",
      `GET /accounts/${ACCOUNT}/tokens/verify`,
    ]);
  });

  it("does not guess an account it was not given", async () => {
    const { fake, client } = setup();
    fake.owner = "account";
    const error = await failed(client.expires());
    expect(error.message).toBe("Invalid API Token");
    expect(fake.calls).toHaveLength(1);
  });

  it("does not ask the account after a failure that is not about the token", async () => {
    const { fake, client } = setup();
    fake.refuse("GET /user/tokens/verify", 500, "Internal error");
    const error = await failed(client.expires(ACCOUNT));
    expect(error.message).toBe("Internal error");
    expect(fake.calls).toHaveLength(1);
  });

  it("fails with the account's answer when neither endpoint takes the token", async () => {
    const { fake, client } = setup();
    fake.refuse("GET /user/tokens/verify", 403, "Forbidden");
    fake.refuse(`GET /accounts/${ACCOUNT}/tokens/verify`, 403, "Not allowed");
    const error = await failed(client.expires(ACCOUNT));
    expect(error.message).toBe("Not allowed");
    expect(error.message).not.toContain(fake.token);
    expect(JSON.stringify(fake.calls)).not.toContain(fake.token);
    expect(fake.calls).toHaveLength(2);
  });
});

describe("failures", () => {
  it("joins Cloudflare's messages with a semicolon", async () => {
    const { fake, client } = setup();
    fake.refuse("GET /zones", 400, "First problem", "Second problem");
    const error = await failed(client.zone(ZONE.name));
    expect(error.message).toBe("First problem; Second problem");
  });

  it("names the status when Cloudflare gives no message", async () => {
    const { fake, client } = setup();
    fake.refuse("GET /zones", 502);
    const error = await failed(client.zone(ZONE.name));
    expect(error.message).toBe("HTTP 502");
  });

  it("does not trust an answer that is not JSON", async () => {
    const client = new Cloudflare(
      "cf-token-example",
      async () => new Response("<html>bad gateway</html>", { status: 502 }),
    );
    await expect(client.zone(ZONE.name)).rejects.toThrow(
      "Cloudflare answered 502.",
    );
  });

  it("gives up after 30 seconds", async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | null | undefined;
    const client = new Cloudflare(
      "cf-token-example",
      (_input, init) =>
        new Promise((_resolve, reject) => {
          signal = init?.signal;
          init?.signal?.addEventListener("abort", () =>
            reject(new Error("aborted")),
          );
        }),
    );
    const failed = expect(client.zone(ZONE.name)).rejects.toThrow(
      "Cloudflare did not answer.",
    );
    await vi.advanceTimersByTimeAsync(29_999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await failed;
    expect(signal?.aborted).toBe(true);
  });

  it("talks to the v4 API with the token only in the header", async () => {
    const { fake, client } = setup();
    await client.zone(ZONE.name);
    expect(fake.calls[0]!.url).toBe(
      `https://api.cloudflare.com/client/v4/zones?name=${ZONE.name}`,
    );
  });
});

describe("the token", () => {
  it("is never in a request line or body", async () => {
    const { fake, client } = setup();
    const host = `web-server-1.${ZONE.name}`;
    const zone = await client.zone(ZONE.name);
    const id = await client.tunnel(zone.account, "krynodes-server-1");
    await client.credentials(zone.account, id);
    await client.point(zone.id, host, id);
    await client.taken(zone.id, host);
    await client.guard(zone.account, host, DASHBOARD_AUD);
    await client.expires();
    await client.unguard(zone.account, host);
    await client.unpoint(zone.id, host);
    await client.deleteTunnel(zone.account, id);
    expect(fake.calls.length).toBeGreaterThan(10);
    expect(JSON.stringify(fake.calls)).not.toContain(fake.token);
  });

  it("is not in the error when Cloudflare refuses it", async () => {
    const fake = cloudflareFake("cf-right-example");
    const client = new Cloudflare("cf-wrong-example", fake.fetch);
    const error = await client.zone(ZONE.name).catch((caught: Error) => caught);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe("Authentication error");
    expect(JSON.stringify(fake.calls)).not.toContain("cf-wrong-example");
  });

  it("is not in the error when the request fails to leave", async () => {
    const client = new Cloudflare("cf-secret-example", async (input, init) => {
      throw new Error(
        `failed ${JSON.stringify(init?.headers)} ${String(input)}`,
      );
    });
    const error = (await client
      .zone(ZONE.name)
      .catch((caught) => caught)) as Error;
    expect(error.message).toBe("Cloudflare did not answer.");
    expect(error.cause).toBeUndefined();
    expect(String(error.stack)).not.toContain("cf-secret-example");
  });
});
