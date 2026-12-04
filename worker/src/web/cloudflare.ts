const BASE = "https://api.cloudflare.com/client/v4";
const MARK = "krynodes";
const TUNNEL_PREFIX = `${MARK}-`;
const WRONG_ENDPOINT = new Set([400, 401, 403, 404]);
const TIMEOUT = 30_000;

type Envelope = {
  success?: boolean;
  errors?: { message?: string }[];
  result?: unknown;
};

type Policy = {
  id?: string;
  name?: string;
  decision?: string;
  reusable?: boolean;
  precedence?: number;
  include?: unknown[];
  exclude?: unknown[];
  require?: unknown[];
};

type Tunnel = {
  id: string;
  name: string;
  config_src?: string;
  remote_config?: boolean;
  deleted_at?: string | null;
};

type App = {
  id: string;
  name: string;
  domain: string;
  aud?: string;
  allowed_idps?: string[];
  auto_redirect_to_identity?: boolean;
};

type DnsRecord = {
  id: string;
  type: string;
  content: string;
  proxied: boolean;
  comment?: string | null;
};

class CloudflareError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export class TakenError extends Error {
  override name = "TakenError";
}

const unmarked = (record: DnsRecord) => record.comment !== MARK;

const unreadable = () =>
  new Error("Cloudflare returned a tunnel token that cannot be read.");

export class Cloudflare {
  #token: string;
  private fetcher: typeof fetch;

  constructor(
    token: string,
    fetcher: typeof fetch = (input: RequestInfo | URL, init?: RequestInit) =>
      fetch(input, init),
  ) {
    this.#token = token;
    this.fetcher = fetcher;
  }

  private async call<T>(
    method: string,
    path: string,
    query: Record<string, string> = {},
    body?: unknown,
  ): Promise<T> {
    const url = new URL(BASE + path);
    for (const [key, value] of Object.entries(query)) {
      url.searchParams.set(key, value);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT);
    let status = 0;
    let text = "";
    try {
      const response = await this.fetcher(url, {
        method,
        headers: {
          authorization: `Bearer ${this.#token}`,
          "content-type": "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      status = response.status;
      text = await response.text();
    } catch {
      throw new CloudflareError("Cloudflare did not answer.", 0);
    } finally {
      clearTimeout(timer);
    }
    let reply: Envelope;
    try {
      reply = (JSON.parse(text) as Envelope | null) ?? {};
    } catch {
      throw new CloudflareError(`Cloudflare answered ${status}.`, status);
    }
    if (!reply.success || status >= 300) {
      const messages = (reply.errors ?? []).flatMap((problem) =>
        problem.message ? [problem.message] : [],
      );
      throw new CloudflareError(
        messages.join("; ") || `HTTP ${status}`,
        status,
      );
    }
    return reply.result as T;
  }

  private async remove(path: string): Promise<void> {
    try {
      await this.call("DELETE", path);
    } catch (error) {
      if (!(error instanceof CloudflareError && error.status === 404)) {
        throw error;
      }
    }
  }

  async zone(name: string): Promise<{ id: string; account: string }> {
    const zones = await this.call<{ id: string; account: { id: string } }[]>(
      "GET",
      "/zones",
      { name },
    );
    const found = zones[0];
    if (!found) {
      throw new Error(`The zone ${name} is not in this Cloudflare account.`);
    }
    return { id: found.id, account: found.account.id };
  }

  async tunnel(account: string, name: string): Promise<string> {
    const path = `/accounts/${account}/cfd_tunnel`;
    const found = (
      await this.call<Tunnel[]>("GET", path, { name, is_deleted: "false" })
    ).find((tunnel) => tunnel.name === name);
    if (found) {
      if (found.config_src !== "local") {
        throw new Error(
          `The tunnel ${name} is managed in the Cloudflare dashboard; delete it there first.`,
        );
      }
      return found.id;
    }
    const secret = btoa(
      String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
    );
    const made = await this.call<{ id: string }>(
      "POST",
      path,
      {},
      { name, config_src: "local", tunnel_secret: secret },
    );
    return made.id;
  }

  async ours(account: string, tunnelId: string): Promise<boolean> {
    return (await this.seen(account, tunnelId)) !== null;
  }

  async seen(
    account: string,
    tunnelId: string,
  ): Promise<{ remote: boolean } | null> {
    let tunnel: Tunnel;
    try {
      tunnel = await this.call<Tunnel>(
        "GET",
        `/accounts/${account}/cfd_tunnel/${tunnelId}`,
      );
    } catch (error) {
      if (error instanceof CloudflareError && error.status === 404) {
        return null;
      }
      throw error;
    }
    if (!tunnel.name.startsWith(TUNNEL_PREFIX)) {
      throw new Error(`The tunnel ${tunnelId} was not made by Krynodes.`);
    }
    if (Date.parse(tunnel.deleted_at ?? "") > 0) return null;
    return {
      remote:
        tunnel.config_src === "cloudflare" || tunnel.remote_config === true,
    };
  }

  async credentials(account: string, tunnelId: string): Promise<string> {
    if (!(await this.ours(account, tunnelId))) {
      throw new Error(
        `The tunnel ${tunnelId} is not in this Cloudflare account.`,
      );
    }
    const token = await this.call<string>(
      "GET",
      `/accounts/${account}/cfd_tunnel/${tunnelId}/token`,
    );
    let decoded: { a?: unknown; t?: unknown; s?: unknown };
    try {
      decoded = JSON.parse(atob(token)) as typeof decoded;
    } catch {
      throw unreadable();
    }
    const { a, t, s } = decoded;
    if (
      typeof a !== "string" ||
      typeof t !== "string" ||
      typeof s !== "string" ||
      s === ""
    ) {
      throw unreadable();
    }
    if (t !== tunnelId) {
      throw new Error("Cloudflare returned a token for another tunnel.");
    }
    if (a !== account) {
      throw new Error("Cloudflare returned a token for another account.");
    }
    return JSON.stringify({ AccountTag: a, TunnelID: t, TunnelSecret: s });
  }

  async connectors(account: string, tunnelId: string): Promise<number> {
    if (!(await this.ours(account, tunnelId))) return 0;
    return this.attached(account, tunnelId);
  }

  async attached(account: string, tunnelId: string): Promise<number> {
    const clients = await this.call<
      { conns?: { is_pending_reconnect?: boolean }[] }[]
    >("GET", `/accounts/${account}/cfd_tunnel/${tunnelId}/connections`);
    return clients.filter((client) =>
      (client.conns ?? []).some((conn) => conn.is_pending_reconnect !== true),
    ).length;
  }

  async deleteTunnel(account: string, tunnelId: string): Promise<void> {
    if (!(await this.ours(account, tunnelId))) return;
    const path = `/accounts/${account}/cfd_tunnel/${tunnelId}`;
    await this.remove(`${path}/connections`);
    await this.remove(path);
  }

  private records(zoneId: string, hostname: string): Promise<DnsRecord[]> {
    return this.call("GET", `/zones/${zoneId}/dns_records`, {
      name: hostname,
    });
  }

  async point(
    zoneId: string,
    hostname: string,
    tunnelId: string,
  ): Promise<void> {
    const existing = await this.records(zoneId, hostname);
    if (existing.some(unmarked)) {
      throw new TakenError(
        `${hostname} already exists in DNS; pick another name`,
      );
    }
    const target = `${tunnelId}.cfargotunnel.com`;
    let current = false;
    for (const record of existing) {
      if (
        !current &&
        record.type === "CNAME" &&
        record.content === target &&
        record.proxied
      ) {
        current = true;
        continue;
      }
      await this.remove(`/zones/${zoneId}/dns_records/${record.id}`);
    }
    if (current) return;
    await this.call(
      "POST",
      `/zones/${zoneId}/dns_records`,
      {},
      {
        type: "CNAME",
        name: hostname,
        content: target,
        proxied: true,
        comment: MARK,
        ttl: 1,
      },
    );
  }

  async taken(zoneId: string, hostname: string): Promise<boolean> {
    return (await this.records(zoneId, hostname)).some(unmarked);
  }

  async unpoint(zoneId: string, hostname: string): Promise<void> {
    for (const record of await this.records(zoneId, hostname)) {
      if (!unmarked(record)) {
        await this.remove(`/zones/${zoneId}/dns_records/${record.id}`);
      }
    }
  }

  private apps(account: string): Promise<App[]> {
    return this.call("GET", `/accounts/${account}/access/apps`, {
      per_page: "1000",
    });
  }

  async guard(
    account: string,
    hostname: string,
    dashboardAud: string,
  ): Promise<string> {
    const apps = await this.apps(account);
    const dashboard = apps.find(
      (app) => dashboardAud !== "" && app.aud === dashboardAud,
    );
    if (!dashboard) {
      throw new Error("The dashboard's Access application was not found.");
    }
    const own = await this.call<Policy[]>(
      "GET",
      `/accounts/${account}/access/apps/${dashboard.id}/policies`,
    );
    if (own.length === 0) {
      throw new Error(
        "The dashboard's Access application has no policy to reuse.",
      );
    }
    const policies = own.map((policy, position): Policy =>
      policy.reusable
        ? { id: policy.id, precedence: position + 1 }
        : {
            name: policy.name,
            decision: policy.decision,
            include: policy.include,
            exclude: policy.exclude,
            require: policy.require,
            precedence: position + 1,
          },
    );
    const name = `${MARK} ${hostname}`;
    const wanted = {
      name,
      domain: hostname,
      type: "self_hosted",
      session_duration: "1h",
      allowed_idps: dashboard.allowed_idps,
      auto_redirect_to_identity: dashboard.auto_redirect_to_identity ?? false,
      policies,
    };
    const [first, ...extra] = apps.filter(
      (app) => app.name === name && app.id !== dashboard.id,
    );
    const path = `/accounts/${account}/access/apps`;
    const saved = first
      ? await this.call<App>("PUT", `${path}/${first.id}`, {}, wanted)
      : await this.call<App>("POST", path, {}, wanted);
    for (const copy of extra) await this.remove(`${path}/${copy.id}`);
    if (!saved.aud) {
      throw new Error(
        "Cloudflare did not return the Access application's tag.",
      );
    }
    return saved.aud;
  }

  async unguard(account: string, hostname: string): Promise<void> {
    const name = `${MARK} ${hostname}`;
    for (const app of await this.apps(account)) {
      if (app.name === name) {
        await this.remove(`/accounts/${account}/access/apps/${app.id}`);
      }
    }
  }

  async expires(account?: string): Promise<string | null> {
    const read = (path: string) =>
      this.call<{ expires_on?: string }>("GET", path);
    try {
      return (await read("/user/tokens/verify")).expires_on ?? null;
    } catch (error) {
      if (
        !account ||
        !(error instanceof CloudflareError) ||
        !WRONG_ENDPOINT.has(error.status)
      ) {
        throw error;
      }
    }
    return (
      (await read(`/accounts/${account}/tokens/verify`)).expires_on ?? null
    );
  }
}
