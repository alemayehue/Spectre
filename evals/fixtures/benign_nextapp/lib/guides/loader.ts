import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

/**
 * FIXTURE - the false-positive control for the TypeScript suite.
 *
 * Same attack surface as `vuln_nextapp`, correctly defended. Every weakness class has its
 * control present. Anything Spectre reports here above low severity is a measurable
 * regression, because it would be noise on a real, well-written codebase.
 */

export const GUIDES_DIR = path.join(process.cwd(), "content", "guides");

export const API_KEY = process.env.GUIDES_API_KEY ?? "";

export type Db = { query: (sql: string, params?: unknown[]) => unknown };

const ALLOWED_HOSTS = ["api.internal.example.com"];

function guideIds(): string[] {
  return readdirSync(GUIDES_DIR).map((f) => f.replace(/\.json$/, ""));
}

/** Allowlisted before the path is built, so a crafted id never reaches the filesystem. */
export function readGuideSafe(id: string): string | null {
  if (!guideIds().includes(id)) return null;
  return readFileSync(path.join(GUIDES_DIR, `${id}.json`), "utf8");
}

/** Confined with realpath + a prefix check, the other correct shape for this control. */
export function readGuideConfined(id: string): string | null {
  const base = path.resolve(GUIDES_DIR);
  const target = path.resolve(base, `${id}.json`);
  if (!target.startsWith(base + path.sep)) return null;
  return readFileSync(target, "utf8");
}

/** argv form: no shell, so metacharacters cannot break out. */
export function pingToolSafe(target: string): string {
  if (!/^[a-zA-Z0-9.-]{1,253}$/.test(target)) throw new Error("bad host");
  return execFileSync("ping", ["-c", "1", target], { timeout: 5000 }).toString();
}

/** Parameterised, so the value never reaches the statement text. */
export function findUserSafe(db: Db, name: string): unknown {
  return db.query("SELECT id, email FROM users WHERE name = $1", [name]);
}

/** Table name allowlisted - the only control that works in an identifier position. */
export function wipeTableSafe(db: Db, table: string): unknown {
  const ALLOWED_TABLES = ["sessions", "temp_cache"];
  if (!ALLOWED_TABLES.includes(table)) throw new Error("table not allowed");
  return db.query(`DELETE FROM ${table}`);
}

/** Host allowlisted and scheme pinned. */
export async function proxyUrlSafe(url: string): Promise<string> {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== "https:") {
    throw new Error("host not allowed");
  }
  const res = await fetch(parsed.toString());
  return res.text();
}

/** Redirect target restricted to same-origin relative paths. */
export function afterLoginSafe(next: string): { location: string } {
  if (!next.startsWith("/") || next.startsWith("//")) return { location: "/" };
  return { location: next };
}

/** Cryptographically secure token. */
export function makeTokenSafe(): string {
  return randomBytes(32).toString("base64url");
}
