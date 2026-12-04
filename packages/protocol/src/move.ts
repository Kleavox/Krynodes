import { z } from "zod";

import {
  ACCOUNT,
  CREDENTIALS,
  HASH,
  HOSTNAME,
  MAX_HOSTNAME,
  TEAM,
  UUID,
} from "./args";
import { POOL_HOST } from "./network";
import { SERVICE_NAME } from "./targets";
import { webPort } from "./web";

export const MOVE_PORT = 20250;

const MAX_COMPOSE = 32768;
const MAX_ADDRESSES = 16;
const MAX_IMAGES = 64;
const WEB_KEYS = ["tunnel", "account", "credentials"] as const;

export interface MoveAddress {
  hostname: string;
  mode: "allow" | "everyone";
  service: string;
  port: number;
  aud: string;
}

export function parseMoveAddresses(text: string): MoveAddress[] | null {
  const entries = text.split(",");
  if (entries.length > MAX_ADDRESSES) return null;
  const found: MoveAddress[] = [];
  for (const entry of entries) {
    const [hostname = "", mode, service = "", port = "", aud = "", ...rest] =
      entry.split("|");
    if (
      rest.length > 0 ||
      (mode !== "allow" && mode !== "everyone") ||
      hostname.length > MAX_HOSTNAME ||
      !HOSTNAME.test(hostname) ||
      found.some((one) => one.hostname === hostname) ||
      !SERVICE_NAME.test(service) ||
      webPort(port) === null ||
      (mode === "allow" ? !HASH.test(aud) : aud !== "-")
    ) {
      return null;
    }
    found.push({ hostname, mode, service, port: Number(port), aud });
  }
  return found;
}

const pattern = (expression: RegExp) => (text: string) => expression.test(text);

export const MOVE_FIELDS = {
  node: pattern(UUID),
  address: pattern(POOL_HOST),
  secret: pattern(/^[A-Za-z0-9_-]{1,512}$/u),
  hash: pattern(HASH),
  images: pattern(HASH),
  addresses: (text: string) => parseMoveAddresses(text) !== null,
  tunnel: pattern(UUID),
  account: pattern(ACCOUNT),
  credentials: pattern(CREDENTIALS),
  team: pattern(TEAM),
};

export function addressesLinked(args: Record<string, string>): boolean {
  const entries =
    args.addresses === undefined ? null : parseMoveAddresses(args.addresses);
  if (entries === null) {
    return ![...WEB_KEYS, "addresses", "team"].some((key) =>
      Object.hasOwn(args, key),
    );
  }
  return (
    WEB_KEYS.every((key) => Object.hasOwn(args, key)) &&
    Object.hasOwn(args, "team") === entries.some((one) => one.mode === "allow")
  );
}

const MOVE_IMAGE = z.strictObject({
  service: z.string().regex(SERVICE_NAME),
  reference: z.string().regex(/^[!-~]{1,512}$/u),
  digest: z.string().regex(/^[^\s@]{1,255}@sha256:[0-9a-f]{64}$/u),
});

export type MoveImage = z.infer<typeof MOVE_IMAGE>;

export async function imagesHash(
  images: readonly MoveImage[],
): Promise<string> {
  const text = [...images]
    .sort((a, b) =>
      a.service < b.service ? -1 : a.service > b.service ? 1 : 0,
    )
    .map((one) => `${one.service}\t${one.reference}\t${one.digest}\n`)
    .join("");
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

export const MOVE_ANSWER = z.strictObject({
  bytes: z.number().int().nonnegative(),
  files: z.number().int().nonnegative(),
  compose: z.string().regex(HASH),
  text: z
    .string()
    .refine((text) => new TextEncoder().encode(text).length <= MAX_COMPOSE),
  access: z.enum(["contained", "full"]),
  network: z.array(z.number().int().min(1).max(65535)).max(32),
  images: z.array(MOVE_IMAGE).max(MAX_IMAGES),
  refusal: z.string().min(1).max(1000).nullable(),
});

export type MoveAnswer = z.infer<typeof MOVE_ANSWER>;
