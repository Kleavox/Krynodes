import { dnsName } from "./network";
import { argsMatch } from "./stacks";
import { PROJECT_NAME, SERVICE_NAME } from "./targets";

export const WEB_ACTIONS = ["open", "close"] as const;
export const WEB_MODES = ["allow", "everyone"] as const;

export type WebMode = (typeof WEB_MODES)[number];

const MAX_EMAILS = 16;
const EMAIL = /^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}$/u;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const ZONE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const TUNNEL = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;

export function webEmails(text: string): string[] | null {
  const list = text.split(",").map((email) => email.trim().toLowerCase());
  return list.length <= MAX_EMAILS &&
    new Set(list).size === list.length &&
    list.every((email) => EMAIL.test(email))
    ? list
    : null;
}

export function webHostname(
  name: string,
  server: string,
  zone: string,
): string | null {
  const label = `${name.toLowerCase()}-${dnsName(server)}`;
  const host = `${label}.${zone}`;
  return LABEL.test(label) && ZONE.test(zone) && host.length <= 253
    ? host
    : null;
}

export const webPort = (text: string): number | null =>
  /^[1-9]\d{0,4}$/u.test(text) && Number(text) <= 65535 ? Number(text) : null;

const pattern = (expression: RegExp) => (text: string) => expression.test(text);

const OPEN = {
  project: pattern(PROJECT_NAME),
  service: pattern(SERVICE_NAME),
  port: (text: string) => webPort(text) !== null,
  tunnel: pattern(TUNNEL),
  account: pattern(/^[0-9a-f]{32}$/u),
  credentials: pattern(/^[A-Za-z0-9_-]{1,4096}$/u),
};

const ALLOW = {
  team: pattern(/^[a-z0-9-]{1,63}$/u),
  aud: pattern(/^[0-9a-f]{64}$/u),
  emails: (text: string) => webEmails(text)?.join(",") === text,
};

const openShape = (mode: WebMode) => ({
  need: {
    ...OPEN,
    mode: (text: string) => text === mode,
    ...(mode === "allow" ? ALLOW : {}),
  },
  may: {},
});

const CLOSE = { need: {}, may: {} };

export function webArgsValid(action: string, args: unknown): boolean {
  if (action === "close") return argsMatch(CLOSE, args);
  return (
    action === "open" &&
    WEB_MODES.some((mode) => argsMatch(openShape(mode), args))
  );
}
