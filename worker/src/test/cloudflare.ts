export const ACCOUNT = "0123456789abcdef0123456789abcdef";
export const ZONE = { id: "zone-1", name: "example.test" };
export const DASHBOARD_AUD = "aud-dashboard";

const BASE = "https://api.cloudflare.com/client/v4";

type Json = Record<string, unknown>;

type Tunnel = {
  id: string;
  name: string;
  config_src: string;
  secret: string;
  connections: number;
  deleted: boolean;
  remote_config?: boolean;
};

type DnsRecord = {
  id: string;
  type: string;
  name: string;
  content: string;
  proxied: boolean;
  comment?: string;
  ttl?: number;
};

type AccessApp = {
  id: string;
  name: string;
  domain: string;
  aud?: string;
  policies?: Json[];
  [key: string]: unknown;
};

type Call = {
  method: string;
  path: string;
  url: string;
  query: Record<string, string>;
  body: string;
};

class Refusal extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const missing = (what: string) => new Refusal(404, `${what} not found`);

const pattern = (template: string) =>
  new RegExp(
    `^${template
      .replace("{a}", ACCOUNT)
      .replace("{z}", ZONE.id)
      .replace("{id}", "([^/]+)")}$`,
    "u",
  );

const envelope = (result: unknown) => ({
  success: true,
  errors: [],
  messages: [],
  result,
});

const failure = (messages: string[]) => ({
  success: false,
  errors: messages.map((message) => ({ code: 10001, message })),
  messages: [],
  result: null,
});

export function cloudflareFake(token = "cf-token-example") {
  let counter = 0;
  const next = (prefix: string) => `${prefix}-${++counter}`;

  const fake = {
    token,
    zones: [{ ...ZONE, account: { id: ACCOUNT } }],
    tunnels: new Map<string, Tunnel>(),
    records: new Map<string, DnsRecord>(),
    apps: new Map<string, AccessApp>([
      [
        "dash",
        {
          id: "dash",
          name: "Krynodes",
          domain: "kry.example.test",
          type: "self_hosted",
          aud: DASHBOARD_AUD,
          allowed_idps: ["idp-1"],
          auto_redirect_to_identity: true,
          policies: [
            {
              id: "pol-1",
              name: "Owner",
              decision: "allow",
              reusable: true,
            },
          ],
        },
      ],
    ]),
    expiresOn: "2027-10-05T00:00:00Z" as string | undefined,
    owner: "user" as "user" | "account",
    calls: [] as Call[],
    scripted: new Map<string, { status: number; body: unknown }>(),
    reply(key: string, result: unknown) {
      fake.scripted.set(key, { status: 200, body: envelope(result) });
    },
    refuse(key: string, status: number, ...messages: string[]) {
      fake.scripted.set(key, { status, body: failure(messages) });
    },
    fetch: undefined as unknown as typeof fetch,
  };

  type Handler = (request: {
    id: string;
    query: URLSearchParams;
    body: Json;
  }) => unknown;

  const live = (id: string) => {
    const tunnel = fake.tunnels.get(id);
    if (!tunnel || tunnel.deleted) throw missing("Tunnel");
    return tunnel;
  };

  const verified = (owner: "user" | "account") => {
    if (fake.owner !== owner) throw new Refusal(401, "Invalid API Token");
    return {
      id: "token-1",
      status: "active",
      ...(fake.expiresOn ? { expires_on: fake.expiresOn } : {}),
    };
  };

  const app = (id: string) => {
    const found = fake.apps.get(id);
    if (!found) throw missing("Application");
    return found;
  };

  const routes: [string, RegExp, Handler][] = [
    [
      "GET",
      pattern("/zones"),
      ({ query }) =>
        fake.zones.filter((zone) => zone.name === query.get("name")),
    ],
    ["GET", pattern("/user/tokens/verify"), () => verified("user")],
    ["GET", pattern("/accounts/{a}/tokens/verify"), () => verified("account")],
    [
      "GET",
      pattern("/accounts/{a}/cfd_tunnel"),
      ({ query }) =>
        [...fake.tunnels.values()]
          .filter(
            (tunnel) =>
              tunnel.name.startsWith(query.get("name") ?? "") &&
              !(query.get("is_deleted") === "false" && tunnel.deleted),
          )
          .map(({ id, name, config_src }) => ({ id, name, config_src })),
    ],
    [
      "POST",
      pattern("/accounts/{a}/cfd_tunnel"),
      ({ body }) => {
        const secret = String(body.tunnel_secret ?? "");
        if (body.config_src !== "local" || atob(secret).length < 32) {
          throw new Refusal(400, "Invalid tunnel request");
        }
        const tunnel = {
          id: crypto.randomUUID(),
          name: String(body.name),
          config_src: "local",
          secret,
          connections: 0,
          deleted: false,
        };
        fake.tunnels.set(tunnel.id, tunnel);
        return { id: tunnel.id, name: tunnel.name };
      },
    ],
    [
      "GET",
      pattern("/accounts/{a}/cfd_tunnel/{id}"),
      ({ id }) => {
        const tunnel = fake.tunnels.get(id);
        if (!tunnel) throw missing("Tunnel");
        return {
          id,
          name: tunnel.name,
          config_src: tunnel.config_src,
          ...(tunnel.remote_config === undefined
            ? {}
            : { remote_config: tunnel.remote_config }),
          deleted_at: tunnel.deleted ? "2026-01-01T00:00:00Z" : null,
        };
      },
    ],
    [
      "GET",
      pattern("/accounts/{a}/cfd_tunnel/{id}/token"),
      ({ id }) =>
        btoa(JSON.stringify({ a: ACCOUNT, t: id, s: live(id).secret })),
    ],
    [
      "GET",
      pattern("/accounts/{a}/cfd_tunnel/{id}/connections"),
      ({ id }) =>
        Array.from({ length: live(id).connections }, (_, index) => ({
          id: `client-${index + 1}`,
          conns: [{ id: `conn-${index + 1}`, is_pending_reconnect: false }],
        })),
    ],
    [
      "DELETE",
      pattern("/accounts/{a}/cfd_tunnel/{id}/connections"),
      ({ id }) => {
        live(id).connections = 0;
        return {};
      },
    ],
    [
      "DELETE",
      pattern("/accounts/{a}/cfd_tunnel/{id}"),
      ({ id }) => {
        const tunnel = live(id);
        if (tunnel.connections > 0) {
          throw new Refusal(
            400,
            "Cannot delete a tunnel with active connections",
          );
        }
        tunnel.deleted = true;
        return { id };
      },
    ],
    [
      "GET",
      pattern("/zones/{z}/dns_records"),
      ({ query }) =>
        [...fake.records.values()].filter(
          (record) => record.name === query.get("name"),
        ),
    ],
    [
      "POST",
      pattern("/zones/{z}/dns_records"),
      ({ body }) => {
        const record = { ...body, id: next("record") } as DnsRecord;
        const taken = [...fake.records.values()].some(
          (other) => other.name === record.name,
        );
        if (taken) {
          throw new Refusal(400, "A record with that host already exists.");
        }
        fake.records.set(record.id, record);
        return record;
      },
    ],
    [
      "DELETE",
      pattern("/zones/{z}/dns_records/{id}"),
      ({ id }) => {
        if (!fake.records.delete(id)) throw missing("Record");
        return { id };
      },
    ],
    [
      "GET",
      pattern("/accounts/{a}/access/apps"),
      () => [...fake.apps.values()],
    ],
    [
      "POST",
      pattern("/accounts/{a}/access/apps"),
      ({ body }) => {
        const created = {
          ...body,
          id: next("app"),
          aud: next("aud").replace(/\D/gu, "").padStart(64, "a"),
        } as AccessApp;
        fake.apps.set(created.id, created);
        return created;
      },
    ],
    [
      "GET",
      pattern("/accounts/{a}/access/apps/{id}/policies"),
      ({ id }) => app(id).policies ?? [],
    ],
    [
      "PUT",
      pattern("/accounts/{a}/access/apps/{id}"),
      ({ id, body }) => {
        const saved = { ...body, id, aud: app(id).aud } as AccessApp;
        fake.apps.set(id, saved);
        return saved;
      },
    ],
    [
      "DELETE",
      pattern("/accounts/{a}/access/apps/{id}"),
      ({ id }) => {
        app(id);
        fake.apps.delete(id);
        return { id };
      },
    ],
  ];

  const answer = (status: number, body: unknown) =>
    Response.json(body, { status });

  fake.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (!request.url.startsWith(`${BASE}/`))
      throw new TypeError("fetch failed");
    const url = new URL(request.url);
    const path = url.pathname.slice("/client/v4".length);
    const text = await request.text();
    fake.calls.push({
      method: request.method,
      path,
      url: request.url,
      query: Object.fromEntries(url.searchParams),
      body: text,
    });
    if (request.headers.get("authorization") !== `Bearer ${fake.token}`) {
      return answer(403, failure(["Authentication error"]));
    }
    const scripted = fake.scripted.get(`${request.method} ${path}`);
    if (scripted) return answer(scripted.status, scripted.body);
    for (const [method, route, handle] of routes) {
      const match = method === request.method ? route.exec(path) : null;
      if (!match) continue;
      try {
        const result = handle({
          id: match[1] ?? "",
          query: url.searchParams,
          body: text ? (JSON.parse(text) as Json) : {},
        });
        return answer(200, envelope(result));
      } catch (error) {
        if (!(error instanceof Refusal)) throw error;
        return answer(error.status, failure([error.message]));
      }
    }
    return answer(404, failure(["No route for that URI"]));
  };

  return fake;
}
