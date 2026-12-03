import crypto from "node:crypto";

export function hash(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}
export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("hex");
}
export function makeLicenseKey(): string {
  const part = () => crypto.randomBytes(3).toString("hex").toUpperCase();
  return `RNT4-${part()}-${part()}-${part()}-${part()}`;
}
