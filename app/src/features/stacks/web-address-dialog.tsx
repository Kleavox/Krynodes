import {
  webHostname,
  webPort,
  type StackEntry,
  type WebMode,
} from "@krynodes/protocol";
import { useState } from "react";

import { Busy } from "@/components/busy";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ActionDialog, type Ask } from "@/features/actions/action-dialog";
import { useRefreshStacks, useSession } from "@/lib/api";
import { shortDate } from "@/lib/format";
import { errorMessage } from "@/lib/http";
import {
  emailList,
  MISMATCH,
  nameOf,
  prepareAddress,
  useWeb,
  type WebAddress,
  type WebStatus,
} from "@/lib/web";
import type { FleetNode, StackNode } from "@/types";

import { FIELD } from "./new-stack-dialog";

export const NOT_SET_UP =
  "Set the Cloudflare token first: set the secret CF_API_TOKEN and the variable CF_ZONE for this Worker.";

const PERMISSIONS = [
  "Account · Cloudflare Tunnel · Edit",
  "Account · Access: Apps and Policies · Edit",
  "Zone · DNS · Edit",
  "Zone · Zone · Read",
];

const MODES: { mode: WebMode; label: string; line: string }[] = [
  {
    mode: "allow",
    label: "Only people I allow",
    line: "The same Cloudflare Access login as this dashboard, and only these emails.",
  },
  { mode: "everyone", label: "Everyone", line: "Anyone with the address." },
];

const NEW = "*new";

export interface Form {
  name: string;
  service: string;
  port: string;
  mode: WebMode;
  emails: string;
  hostname?: string;
}

export interface Context {
  nodeId: string;
  project: string;
  server: string;
  zone: string;
  allow: boolean;
  services: string[];
  email: string;
}

export function formFor(
  address: WebAddress | undefined,
  context: Context,
): Form {
  const name = address
    ? nameOf(address.hostname, context.server, context.zone)
    : context.project;
  const kept = address !== undefined && name === address.hostname;
  return {
    name: kept ? name.split(".")[0]! : name,
    service: address?.service ?? context.services[0] ?? "",
    port: address?.port ? String(address.port) : "",
    mode: address?.mode ?? (context.allow ? "allow" : "everyone"),
    emails: context.email,
    ...(kept ? { hostname: address.hostname } : {}),
  };
}

const hostOf = (form: Form, context: Context) =>
  form.hostname ?? webHostname(form.name, context.server, context.zone);

export function problem(form: Form, context: Context): string | null {
  if (!hostOf(form, context)) {
    return "Use letters, digits and - in a name.";
  }
  if (!context.services.includes(form.service)) return "Choose a service.";
  if (webPort(form.port) === null) return "Choose a port from 1 to 65535.";
  if (form.mode === "allow") {
    if (!context.allow) return "This dashboard has no Access login.";
    if (emailList(form.emails) === null) {
      return "Give 1 to 16 different emails, one per line.";
    }
  }
  return null;
}

export function tokenLine(expiresOn: string | null): string {
  const at = expiresOn ? Date.parse(expiresOn) : Number.NaN;
  const date = Number.isNaN(at)
    ? "--"
    : `${shortDate(at)} ${new Date(at).getFullYear()}`;
  return `The Cloudflare token expires on ${date}.`;
}

export function prepareAsk(
  form: Form,
  context: Context,
  existing: WebAddress | undefined,
): Promise<Ask> {
  const issue = problem(form, context);
  if (issue) return Promise.reject(new Error(issue));
  const emails = form.mode === "allow" ? emailList(form.emails) : null;
  return prepareAddress({
    nodeId: context.nodeId,
    project: context.project,
    service: form.service,
    port: Number(form.port),
    mode: form.mode,
    name: form.name,
    ...(emails ? { emails } : {}),
    ...(existing ? { hostname: existing.hostname } : {}),
  }).then(({ hostname, args }) => {
    if (hostname !== hostOf(form, context)) {
      throw new Error(MISMATCH);
    }
    const who =
      args.mode === "allow"
        ? `Only ${(args.emails ?? "").split(",").join(", ")}, signed in through the Access team ${args.team}, can open it.`
        : "Anyone can open it.";
    const replaces =
      existing?.mode === "allow" && args.mode === "allow"
        ? ` This list replaces the one ${context.server} has now.`
        : "";
    const label = existing ? "Save" : "Open";
    return {
      kind: "web",
      action: "open",
      name: hostname,
      args,
      title: `${label} Web Address ${hostname}`,
      heading: `${label} Web Address ${hostname}`,
      body: `${hostname} opens ${args.service} port ${args.port} of ${args.project} through ${context.server}'s tunnel. ${who}${replaces}`,
      confirm: label,
    };
  });
}

export function closeAsk(address: WebAddress, context: Context): Ask {
  const host = address.hostname;
  return {
    kind: "web",
    action: "close",
    name: host,
    args: {},
    title: `Close Web Address ${host}`,
    heading: `Close Web Address ${host}?`,
    body: `${host} stops answering. ${context.project} keeps running.`,
    confirm: "Close Web Address",
    destructive: true,
  };
}

export function Permissions() {
  return (
    <ul className="list-disc space-y-1 pl-5 text-sm">
      {PERMISSIONS.map((line) => (
        <li key={line}>{line}</li>
      ))}
    </ul>
  );
}

export function WebFields({
  form,
  onChange,
  onPick,
  context,
  addresses,
  host,
  expiresOn,
}: {
  form: Form;
  onChange: (patch: Partial<Form>) => void;
  onPick: (hostname: string) => void;
  context: Context;
  addresses: WebAddress[];
  host: string | null;
  expiresOn: string | null;
}) {
  const existing = addresses.find((one) => one.hostname === host);
  const issue = problem(form, context);
  const emailsBad = emailList(form.emails) === null;
  const portBad = form.port !== "" && webPort(form.port) === null;
  return (
    <div className="space-y-4">
      {addresses.length > 0 && (
        <div className="space-y-2">
          <Label htmlFor="web-address">Address</Label>
          <Select value={existing?.hostname ?? NEW} onValueChange={onPick}>
            <SelectTrigger id="web-address" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {addresses.map((one) => (
                <SelectItem key={one.hostname} value={one.hostname}>
                  {one.hostname}
                </SelectItem>
              ))}
              <SelectItem value={NEW}>New Address</SelectItem>
            </SelectContent>
          </Select>
        </div>
      )}
      <div className="space-y-2">
        <Label htmlFor="web-service">Service</Label>
        <Select
          value={form.service}
          onValueChange={(service) => onChange({ service })}
        >
          <SelectTrigger id="web-service" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {context.services.map((one) => (
              <SelectItem key={one} value={one}>
                {one}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="space-y-2">
        <Label htmlFor="web-port">Port</Label>
        <Input
          id="web-port"
          inputMode="numeric"
          autoComplete="off"
          value={form.port}
          aria-invalid={portBad}
          onChange={(event) => onChange({ port: event.target.value })}
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="web-name">Name</Label>
        <Input
          id="web-name"
          autoComplete="off"
          spellCheck={false}
          maxLength={63}
          readOnly={form.hostname !== undefined}
          value={form.name}
          onChange={(event) => onChange({ name: event.target.value })}
        />
        <p className="text-xs text-muted-foreground">
          {host ? (
            <>
              Hostname <span className="font-mono">{host}</span>
            </>
          ) : (
            "Use letters, digits and - in a name."
          )}
        </p>
      </div>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Who Can Open</legend>
        {MODES.map(({ mode, label, line }) => {
          const blocked = mode === "allow" && !context.allow;
          return (
            <label key={mode} className="flex items-start gap-2 text-sm">
              <input
                type="radio"
                name="web-mode"
                value={mode}
                disabled={blocked}
                checked={form.mode === mode}
                onChange={() => onChange({ mode })}
                className="mt-1"
              />
              <span>
                <span className="font-medium">{label}</span>
                <span className="block text-muted-foreground">
                  {blocked ? "This dashboard has no Access login." : line}
                </span>
              </span>
            </label>
          );
        })}
      </fieldset>
      {form.mode === "allow" && (
        <div className="space-y-2">
          <Label htmlFor="web-emails">Emails</Label>
          <textarea
            id="web-emails"
            rows={4}
            spellCheck={false}
            autoComplete="off"
            className={FIELD}
            aria-invalid={emailsBad}
            value={form.emails}
            onChange={(event) => onChange({ emails: event.target.value })}
          />
          <p className="text-xs text-muted-foreground">
            {existing?.mode === "allow"
              ? `One per line, up to 16. This list replaces the one ${context.server} has now.`
              : "One per line, up to 16."}
          </p>
        </div>
      )}
      <p className="text-xs text-muted-foreground">{tokenLine(expiresOn)}</p>
      {issue && <p className="text-xs text-muted-foreground">{issue}</p>}
    </div>
  );
}

const FRAME = "max-h-[90dvh] overflow-y-auto sm:max-w-lg";

function Editor({
  node,
  entry,
  stack,
  web,
  zone,
  email,
  onClose,
}: {
  node: FleetNode;
  entry: StackNode;
  stack: StackEntry;
  web: WebStatus;
  zone: string;
  email: string;
  onClose: () => void;
}) {
  const refresh = useRefreshStacks();
  const context: Context = {
    nodeId: node.id,
    project: stack.project,
    server: entry.name,
    zone,
    allow: web.allow,
    services: stack.services.map((one) => one.service),
    email,
  };
  const mine = web.addresses.filter(
    (one) => one.nodeId === node.id && one.project === stack.project,
  );
  const [form, setForm] = useState(() => formFor(mine[0], context));
  const [ask, setAsk] = useState<Ask | null>(null);
  const [finished, setFinished] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const host = hostOf(form, context);
  const existing = mine.find((one) => one.hostname === host);
  const blocked = problem(form, context);

  if (ask) {
    return (
      <ActionDialog
        node={node}
        ask={ask}
        onClose={() => (finished ? onClose() : setAsk(null))}
        onDone={(row) => {
          if (row.status === "done") setFinished(true);
          refresh();
        }}
      />
    );
  }

  const pick = (hostname: string) => {
    const chosen = mine.find((one) => one.hostname === hostname);
    setForm(
      chosen
        ? formFor(chosen, context)
        : { ...formFor(undefined, context), name: "" },
    );
  };
  const submit = () => {
    setPreparing(true);
    setError(null);
    void prepareAsk(form, context, existing)
      .then(
        (made) => {
          setAsk(made);
          refresh();
        },
        (cause: unknown) => setError(errorMessage(cause)),
      )
      .finally(() => setPreparing(false));
  };

  return (
    <Dialog open onOpenChange={(open) => !open && !preparing && onClose()}>
      <DialogContent className={FRAME} showCloseButton={!preparing}>
        <DialogHeader>
          <DialogTitle>{`Web Address ${stack.project}`}</DialogTitle>
          <DialogDescription>
            {`${entry.name} serves one port of ${stack.project} at a public address through Cloudflare. Opening or changing one is signed with your passkey.`}
          </DialogDescription>
        </DialogHeader>
        <WebFields
          form={form}
          onChange={(patch) => setForm((now) => ({ ...now, ...patch }))}
          onPick={pick}
          context={context}
          addresses={mine}
          host={host}
          expiresOn={web.expiresOn}
        />
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        {preparing && (
          <p role="status" className="text-sm text-muted-foreground">
            <Busy>Asking Cloudflare</Busy>
          </p>
        )}
        <DialogFooter>
          <Button variant="ghost" disabled={preparing} onClick={onClose}>
            Cancel
          </Button>
          {existing && (
            <Button
              variant="destructive"
              disabled={preparing}
              onClick={() => setAsk(closeAsk(existing, context))}
            >
              Close Web Address
            </Button>
          )}
          <Button disabled={blocked !== null || preparing} onClick={submit}>
            {existing ? "Save" : "Open"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function WebAddressDialog({
  node,
  entry,
  stack,
  onClose,
}: {
  node: FleetNode;
  entry: StackNode;
  stack: StackEntry;
  onClose: () => void;
}) {
  const web = useWeb();
  const session = useSession();
  const data = web.data;
  if (data?.setUp && data.zone) {
    return (
      <Editor
        node={node}
        entry={entry}
        stack={stack}
        web={data}
        zone={data.zone}
        email={session.data?.identity?.email ?? ""}
        onClose={onClose}
      />
    );
  }
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className={FRAME}>
        <DialogHeader>
          <DialogTitle>{`Web Address ${stack.project}`}</DialogTitle>
          <DialogDescription>
            {data
              ? NOT_SET_UP
              : web.isError
                ? errorMessage(web.error)
                : "Reading the web addresses."}
          </DialogDescription>
        </DialogHeader>
        {data && <Permissions />}
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
