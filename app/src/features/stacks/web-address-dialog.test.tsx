import type { StackEntry } from "@krynodes/protocol";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { runAction } from "@/features/actions/run-action";
import { fromB64url } from "@/lib/passkeys";
import { queryKeys } from "@/lib/query-client";
import { S1, S2 } from "@/lib/rules-test-utils";
import { endSession } from "@/lib/sign";
import type { WebAddress, WebStatus } from "@/lib/web";
import type { FleetNode, StackNode } from "@/types";

import {
  closeAsk,
  formFor,
  NOT_SET_UP,
  Permissions,
  prepareAsk,
  problem,
  tokenLine,
  WebAddressDialog,
  WebFields,
  type Context,
  type Form,
} from "./web-address-dialog";

const PASSKEY = "AAECAwQFBgcICQoLDA0ODw";
const TUNNEL = "0f8fad5b-d9cb-469f-a165-70867728950e";

const node: FleetNode = {
  id: S1,
  name: "server-1",
  hostname: null,
  os: "Debian 13",
  arch: "amd64",
  version: "0.7.96",
  online: true,
  lastSeenAt: null,
  trust: { version: 2, core: [PASSKEY], access: [PASSKEY] },
  update: null,
  kind: "server",
  address: "10.88.37.11",
  via: null,
  ms: null,
  request: null,
};

const context = (patch: Partial<Context> = {}): Context => ({
  nodeId: S1,
  project: "web",
  server: "server-1",
  zone: "example.test",
  allow: true,
  services: ["app", "db"],
  email: "owner@example.test",
  ...patch,
});

const address = (patch: Partial<WebAddress> = {}): WebAddress => ({
  hostname: "web-server-1.example.test",
  nodeId: S1,
  project: "web",
  service: "app",
  port: 8080,
  mode: "allow",
  state: "open",
  message: null,
  ...patch,
});

const text = (html: string) => html.replace(/<[^>]+>/gu, " ");

const fields = (
  form: Form,
  patch: Partial<Parameters<typeof WebFields>[0]> = {},
) =>
  renderToStaticMarkup(
    <WebFields
      form={form}
      onChange={() => undefined}
      onPick={() => undefined}
      context={context()}
      addresses={[]}
      host="web-server-1.example.test"
      expiresOn={null}
      {...patch}
    />,
  );

function answers(handler?: (body: Record<string, unknown>) => unknown) {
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
  const sent: { url: string; body: Record<string, unknown> }[] = [];
  const commands: Record<string, unknown>[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      sent.push({ url, body });
      if (url === "/api/web/addresses") {
        return new Response(JSON.stringify(handler?.(body)), { status: 200 });
      }
      const signed = JSON.parse(String(body.signed)) as { command: string };
      commands.push(
        JSON.parse(new TextDecoder().decode(fromB64url(signed.command))),
      );
      return new Response(
        JSON.stringify({
          id: body.id,
          nodeId: S1,
          kind: body.kind,
          name: body.name,
          action: body.action,
          title: body.title,
          status: "done",
          message: "Done.",
          output: null,
          createdAt: "2026-11-28T10:00:00.000Z",
          finishedAt: "2026-11-28T10:00:01.000Z",
        }),
        { status: 201 },
      );
    }),
  );
  return { sent, commands };
}

const echo = (body: Record<string, unknown>) => ({
  hostname: "web-server-1.example.test",
  args: {
    project: body.project,
    service: body.service,
    port: String(body.port),
    tunnel: TUNNEL,
    account: "b".repeat(32),
    credentials: "c3RhbmQtaW4",
    mode: body.mode,
    ...(body.mode === "allow"
      ? { team: "example", aud: "a".repeat(64), emails: body.emails }
      : {}),
  },
});

afterEach(() => {
  vi.unstubAllGlobals();
  endSession();
});

describe("the dialog when nothing is set up", () => {
  it("names the secret and the variable, and the four permissions", () => {
    expect(NOT_SET_UP).toBe(
      "Set the Cloudflare token first: set the secret CF_API_TOKEN and the variable CF_ZONE for this Worker.",
    );
    const shown = text(renderToStaticMarkup(<Permissions />));
    for (const line of [
      "Account · Cloudflare Tunnel · Edit",
      "Account · Access: Apps and Policies · Edit",
      "Zone · DNS · Edit",
      "Zone · Zone · Read",
    ]) {
      expect(shown).toContain(line);
    }
    expect(shown).not.toContain("Port");
  });
});

describe("the form", () => {
  it("prefills the name with the project and shows the hostname it makes", () => {
    const form = formFor(undefined, context());
    expect(form.name).toBe("web");
    const html = fields(form);
    expect(text(html)).toContain("web-server-1.example.test");
    expect(html).toContain('value="web"');
  });

  it("says so when the name makes no hostname", () => {
    const shown = text(
      fields({ ...formFor(undefined, context()), name: "-" }, { host: null }),
    );
    expect(shown).toContain("Use letters, digits and - in a name.");
    expect(shown).not.toContain("web-server-1.example.test");
  });

  it("offers the stack's services and a port", () => {
    const html = fields(formFor(undefined, context()));
    expect(html).toContain("Service");
    expect(html).toContain("Port");
    expect(text(html)).toContain("Who Can Open");
    expect(text(html)).toContain("Only people I allow");
    expect(text(html)).toContain(
      "The same Cloudflare Access login as this dashboard, and only these emails.",
    );
    expect(text(html)).toContain("Everyone");
    expect(text(html)).toContain("Anyone with the address.");
  });

  it("disables Only people I allow when the dashboard has no Access login", () => {
    const ctx = context({ allow: false });
    const form = formFor(undefined, ctx);
    expect(form.mode).toBe("everyone");
    const html = fields(form, { context: ctx });
    expect(text(html)).toContain("This dashboard has no Access login.");
    const radio = (value: string) =>
      html.match(new RegExp(`<input[^>]*value="${value}"[^>]*>`, "u"))?.[0];
    expect(radio("allow")).toContain('disabled=""');
    expect(radio("everyone")).toContain('checked=""');
    expect(radio("everyone")).not.toContain("disabled");
    expect(html).not.toContain("Emails");
  });

  it("prefills the Emails with the signed-in email, for a new address and on Save alike", () => {
    const fresh = formFor(undefined, context());
    expect(fresh.emails).toBe("owner@example.test");
    expect(fields(fresh)).toContain("owner@example.test</textarea>");
    const saved = formFor(
      address({ mode: "allow", port: 9000, service: "db" }),
      context(),
    );
    expect(saved).toMatchObject({
      name: "web",
      service: "db",
      port: "9000",
      mode: "allow",
      emails: "owner@example.test",
    });
  });

  it("shows no Emails for Everyone", () => {
    const form = {
      ...formFor(undefined, context()),
      mode: "everyone" as const,
    };
    expect(text(fields(form))).not.toContain("Emails");
    expect(text(fields(formFor(undefined, context())))).toContain("Emails");
  });

  it("shows no address picker until the stack has an address", () => {
    expect(text(fields(formFor(undefined, context())))).not.toContain(
      "New Address",
    );
    const html = fields(formFor(address(), context()), {
      addresses: [
        address(),
        address({ hostname: "api-server-1.example.test" }),
      ],
    });
    expect(text(html)).toContain("Address");
    expect(html).toContain('id="web-address"');
  });

  it("a bad email, an empty list, a bad port or no service blocks Open", () => {
    const ctx = context();
    const good = { ...formFor(undefined, ctx), port: "8080" };
    expect(problem(good, ctx)).toBeNull();
    expect(problem({ ...good, emails: "owner@example.test\nnope" }, ctx)).toBe(
      "Give 1 to 16 different emails, one per line.",
    );
    expect(problem({ ...good, emails: "" }, ctx)).toBe(
      "Give 1 to 16 different emails, one per line.",
    );
    expect(problem({ ...good, port: "" }, ctx)).toBe(
      "Choose a port from 1 to 65535.",
    );
    expect(problem({ ...good, service: "cache" }, ctx)).toBe(
      "Choose a service.",
    );
    expect(problem({ ...good, name: "-" }, ctx)).toBe(
      "Use letters, digits and - in a name.",
    );
    expect(
      problem(
        { ...good, emails: "owner@example.test\nnope", mode: "everyone" },
        ctx,
      ),
    ).toBeNull();
  });

  it("an allow address cannot be saved while the dashboard has no Access login", () => {
    const ctx = context({ allow: false });
    const form = {
      ...formFor(address({ mode: "allow" }), ctx),
      port: "8080",
    };
    expect(form.mode).toBe("allow");
    expect(problem(form, ctx)).toBe("This dashboard has no Access login.");
  });

  it("says why Open is disabled, and nothing when it is not", () => {
    const ctx = context();
    const bad = { ...formFor(undefined, ctx), port: "" };
    expect(text(fields(bad))).toContain("Choose a port from 1 to 65535.");
    const good = { ...bad, port: "8080" };
    for (const line of [
      "Choose a port",
      "Choose a service.",
      "Use letters, digits",
      "Give 1 to 16",
    ]) {
      expect(text(fields(good))).not.toContain(line);
    }
  });

  it("says when the Cloudflare token expires, or -- when it is not known", () => {
    expect(tokenLine("2026-12-31T00:00:00Z")).toBe(
      "The Cloudflare token expires on 31 Dec 2026.",
    );
    expect(tokenLine(null)).toBe("The Cloudflare token expires on --.");
    expect(tokenLine("soon")).toBe("The Cloudflare token expires on --.");
    expect(text(fields(formFor(undefined, context())))).toContain(
      "The Cloudflare token expires on --.",
    );
    expect(
      text(
        fields(formFor(undefined, context()), {
          expiresOn: "2026-12-31T00:00:00Z",
        }),
      ),
    ).toContain("The Cloudflare token expires on 31 Dec 2026.");
  });
});

describe("Open and Save", () => {
  it("asks the Worker, then signs web/open with the args it gave, unchanged", async () => {
    const { sent, commands } = answers(echo);
    const form: Form = {
      name: "Web",
      service: "app",
      port: "8080",
      mode: "allow",
      emails: "Owner@Example.test\nfriend@example.test\n",
    };
    const ask = await prepareAsk(form, context(), undefined);
    expect(sent).toHaveLength(1);
    expect(sent[0]).toEqual({
      url: "/api/web/addresses",
      body: {
        nodeId: S1,
        project: "web",
        service: "app",
        port: 8080,
        mode: "allow",
        name: "Web",
        emails: "owner@example.test,friend@example.test",
      },
    });
    expect(ask).toMatchObject({
      kind: "web",
      action: "open",
      name: "web-server-1.example.test",
      heading: "Open Web Address web-server-1.example.test",
      confirm: "Open",
    });
    expect(ask.destructive).toBeUndefined();
    const row = await runAction(new QueryClient(), node, ask);
    expect(row.status).toBe("done");
    expect(sent).toHaveLength(2);
    expect(commands).toHaveLength(1);
    expect(commands[0]).toMatchObject({
      kind: "web",
      action: "open",
      name: "web-server-1.example.test",
      args: echo(sent[0]!.body).args,
    });
    expect((commands[0]!.args as Record<string, string>).emails).toBe(
      "owner@example.test,friend@example.test",
    );
  });

  it("names the emails and the team in the confirm", async () => {
    answers(echo);
    const ask = await prepareAsk(
      {
        name: "web",
        service: "app",
        port: "8080",
        mode: "allow",
        emails: "owner@example.test\nfriend@example.test",
      },
      context(),
      undefined,
    );
    expect(ask.body).toBe(
      "web-server-1.example.test opens app port 8080 of web through server-1's tunnel. Only owner@example.test, friend@example.test, signed in through the Access team example, can open it.",
    );
  });

  it("says on Save that the list replaces the one the server has now", async () => {
    answers(echo);
    const ask = await prepareAsk(
      {
        name: "web",
        service: "app",
        port: "8080",
        mode: "allow",
        emails: "owner@example.test",
      },
      context(),
      address(),
    );
    expect(ask.confirm).toBe("Save");
    expect(ask.heading).toBe("Save Web Address web-server-1.example.test");
    expect(ask.body).toMatch(
      / can open it\. This list replaces the one server-1 has now\.$/u,
    );
  });

  it("says nothing of a list to replace when the address had none", async () => {
    answers(echo);
    const ask = await prepareAsk(
      {
        name: "web",
        service: "app",
        port: "8080",
        mode: "allow",
        emails: "owner@example.test",
      },
      context(),
      address({ mode: "everyone" }),
    );
    expect(ask.confirm).toBe("Save");
    expect(ask.body).not.toContain("replaces");
    expect(
      text(
        fields(formFor(address({ mode: "everyone" }), context()), {
          addresses: [address({ mode: "everyone" })],
        }),
      ),
    ).not.toContain("replaces");
    expect(
      text(fields(formFor(address(), context()), { addresses: [address()] })),
    ).toContain("This list replaces the one server-1 has now.");
  });

  it("refuses an answer for a different hostname than the one previewed, and signs nothing", async () => {
    const { sent } = answers((body) => ({
      ...echo(body),
      hostname: "other-server-1.example.test",
    }));
    await expect(
      prepareAsk(
        {
          name: "web",
          service: "app",
          port: "8080",
          mode: "allow",
          emails: "owner@example.test",
        },
        context(),
        undefined,
      ),
    ).rejects.toThrow(
      "The answer does not match what was asked. Nothing was signed.",
    );
    expect(sent.map((one) => one.url)).toEqual(["/api/web/addresses"]);
  });

  it("an Everyone address says anyone can open it and sends no emails", async () => {
    const { sent } = answers(echo);
    const ask = await prepareAsk(
      {
        name: "web",
        service: "app",
        port: "8080",
        mode: "everyone",
        emails: "stale@example.test",
      },
      context(),
      address({ mode: "everyone" }),
    );
    expect("emails" in sent[0]!.body).toBe(false);
    expect(ask.body).toBe(
      "web-server-1.example.test opens app port 8080 of web through server-1's tunnel. Anyone can open it.",
    );
    expect(ask.args).not.toHaveProperty("emails");
  });

  it("keeps the hostname of an address that moved here, and its name cannot change", async () => {
    const moved = address({
      hostname: "hello-server-1.example.test",
      nodeId: S2,
      project: "hello",
    });
    const ctx = context({ nodeId: S2, server: "server-2", project: "hello" });
    const form = formFor(moved, ctx);
    expect(form).toMatchObject({
      name: "hello-server-1",
      hostname: "hello-server-1.example.test",
    });
    expect(problem({ ...form, emails: "owner@example.test" }, ctx)).toBeNull();
    const html = fields(form, {
      context: ctx,
      addresses: [moved],
      host: "hello-server-1.example.test",
    });
    expect(html.match(/<input[^>]*id="web-name"[^>]*>/u)?.[0]).toContain(
      'readOnly=""',
    );
    expect(text(html)).toContain("hello-server-1.example.test");
    const { sent } = answers((body) => ({
      ...echo(body),
      hostname: "hello-server-1.example.test",
    }));
    const ask = await prepareAsk(form, ctx, moved);
    expect(sent[0]!.body).toMatchObject({
      hostname: "hello-server-1.example.test",
      name: "hello-server-1",
    });
    expect(ask.name).toBe("hello-server-1.example.test");
    expect(
      fields(formFor(address(), context()), { addresses: [address()] }).match(
        /<input[^>]*id="web-name"[^>]*>/u,
      )?.[0],
    ).not.toContain("readOnly");
  });

  it("sends the hostname of an address it saves", async () => {
    const { sent } = answers(echo);
    await prepareAsk(
      {
        name: "web",
        service: "app",
        port: "8080",
        mode: "everyone",
        emails: "",
      },
      context(),
      address({ mode: "everyone" }),
    );
    expect(sent[0]!.body.hostname).toBe("web-server-1.example.test");
  });

  it("shows the Worker's refusal as it was sent", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              code: "NAME_TAKEN",
              message: "web-server-1.example.test is used by api on server-2.",
            }),
            { status: 409 },
          ),
      ),
    );
    await expect(
      prepareAsk(
        {
          name: "web",
          service: "app",
          port: "8080",
          mode: "everyone",
          emails: "",
        },
        context(),
        undefined,
      ),
    ).rejects.toThrow("web-server-1.example.test is used by api on server-2.");
  });
});

describe("Close Web Address", () => {
  it("signs web/close with no args", async () => {
    const { sent, commands } = answers();
    const ask = closeAsk(address(), context());
    expect(ask).toMatchObject({
      kind: "web",
      action: "close",
      name: "web-server-1.example.test",
      args: {},
      destructive: true,
      confirm: "Close Web Address",
      heading: "Close Web Address web-server-1.example.test?",
      body: "web-server-1.example.test stops answering. web keeps running.",
    });
    await runAction(new QueryClient(), node, ask);
    expect(sent.map((one) => one.url)).toEqual(["/api/actions"]);
    expect(commands[0]).toMatchObject({
      kind: "web",
      action: "close",
      name: "web-server-1.example.test",
    });
    expect(commands[0]!.args ?? {}).toEqual({});
  });
});

describe("the dialog", () => {
  const stack: StackEntry = {
    project: "web",
    title: null,
    directory: "/var/lib/kry/compose/web",
    own: true,
    access: "contained",
    running: 1,
    total: 1,
    rollback: false,
    network: [],
    services: [{ service: "app", container: "web-app-1" }],
  };
  const entry: StackNode = {
    nodeId: S1,
    name: "server-1",
    online: true,
    docker: "ready",
    compose: "2.29.1",
    stacks: [stack],
    containers: [],
    units: [],
    removed: [],
    updatedAt: "2026-11-28T10:00:00.000Z",
  };

  const render = (web: WebStatus | undefined) => {
    const client = new QueryClient();
    if (web) client.setQueryData(queryKeys.web, web);
    client.setQueryData(queryKeys.session, {
      authenticated: true,
      via: "access",
      identity: { id: "u1", email: "owner@example.test", username: null },
    });
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <WebAddressDialog
          node={node}
          entry={entry}
          stack={stack}
          onClose={() => undefined}
        />
      </QueryClientProvider>,
    );
  };

  it("builds its form from the list, set up or not, loaded or not", () => {
    const status = (patch: Partial<WebStatus>): WebStatus => ({
      setUp: true,
      zone: "example.test",
      allow: true,
      expiresOn: null,
      addresses: [address()],
      ...patch,
    });
    expect(() => render(status({}))).not.toThrow();
    expect(() => render(status({ allow: false, addresses: [] }))).not.toThrow();
    expect(() =>
      render(status({ setUp: false, zone: null, addresses: [] })),
    ).not.toThrow();
    expect(() => render(undefined)).not.toThrow();
  });
});
