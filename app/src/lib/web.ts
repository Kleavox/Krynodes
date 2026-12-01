import {
  dnsName,
  webArgsValid,
  webEmails,
  type WebMode,
} from "@krynodes/protocol";
import { useQuery } from "@tanstack/react-query";

import { apiFetch } from "./http";
import { queryKeys } from "./query-client";

export interface WebAddress {
  hostname: string;
  nodeId: string;
  project: string;
  service: string | null;
  port: number | null;
  mode: WebMode | null;
  state: "opening" | "open" | "failed";
  message: string | null;
}

export interface WebStatus {
  setUp: boolean;
  zone: string | null;
  allow: boolean;
  expiresOn: string | null;
  addresses: WebAddress[];
}

export interface AddressRequest {
  nodeId: string;
  project: string;
  service: string;
  port: number;
  mode: WebMode;
  name: string;
  emails?: string;
  hostname?: string;
}

export interface Prepared {
  hostname: string;
  args: Record<string, string>;
}

export const MISMATCH =
  "The answer does not match what was asked. Nothing was signed.";

export function useWeb() {
  return useQuery({
    queryKey: queryKeys.web,
    queryFn: () => apiFetch<WebStatus>("/api/web"),
  });
}

export function emailList(text: string): string | null {
  const lines = text
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter(Boolean);
  return webEmails(lines.join(","))?.join(",") ?? null;
}

export function nameOf(hostname: string, server: string, zone: string): string {
  const suffix = `-${dnsName(server)}.${zone}`;
  return hostname.endsWith(suffix)
    ? hostname.slice(0, -suffix.length)
    : hostname;
}

export async function prepareAddress(
  request: AddressRequest,
): Promise<Prepared> {
  const prepared = await apiFetch<Prepared>("/api/web/addresses", {
    method: "POST",
    body: JSON.stringify(request),
  });
  const asked: Record<string, string> = {
    project: request.project,
    service: request.service,
    port: String(request.port),
    mode: request.mode,
    ...(request.emails === undefined ? {} : { emails: request.emails }),
  };
  if (
    !webArgsValid("open", prepared.args) ||
    Object.entries(asked).some(([key, value]) => prepared.args[key] !== value)
  ) {
    throw new Error(MISMATCH);
  }
  return prepared;
}
