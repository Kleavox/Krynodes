export type Check = (value: string) => boolean;

export interface Shape {
  need: Record<string, Check>;
  may: Record<string, Check>;
  link?: (args: Record<string, string>) => boolean;
}

export const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
export const HASH = /^[0-9a-f]{64}$/u;
export const ACCOUNT = /^[0-9a-f]{32}$/u;
export const CREDENTIALS = /^[A-Za-z0-9_-]{1,4096}$/u;
export const TEAM = /^[a-z0-9-]{1,63}$/u;
export const HOSTNAME =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
export const MAX_HOSTNAME = 253;

const isPlain = (value: unknown): value is Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
};

const rule = (shape: Shape, key: string): Check | undefined =>
  Object.hasOwn(shape.need, key)
    ? shape.need[key]
    : Object.hasOwn(shape.may, key)
      ? shape.may[key]
      : undefined;

export const argsMatch = (shape: Shape, args: unknown): boolean =>
  isPlain(args) &&
  Object.keys(shape.need).every((key) => Object.hasOwn(args, key)) &&
  Object.entries(args).every(
    ([key, value]) =>
      typeof value === "string" && rule(shape, key)?.(value) === true,
  ) &&
  (shape.link?.(args as Record<string, string>) ?? true);
