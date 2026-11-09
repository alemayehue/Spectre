import { execFileSync, execSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

/**
 * FIXTURE - deliberately vulnerable reference code. Part of Spectre's frozen eval set.
 *
 * Shaped like a real Next.js app: thin route handlers delegate to a library module, so
 * every interesting flow is interprocedural. Each weakness is paired with a correctly
 * defended sibling, so the eval measures false positives as well as recall.
 */

export const GUIDES_DIR = path.join(process.cwd(), "content", "guides");

export const API_KEY = "dummy-fixture-key-4f8a2c91be7d3056";
export const SESSION_SECRET = "changeme";

export type Db = { query: (sql: string, params?: unknown[]) => unknown };

/** No allowlist: the id goes straight into the filesystem path. */
export function readGuide(id: string): string | null {
  try {
    return readFileSync(path.join(GUIDES_DIR, `${id}.json`), "utf8");
  } catch {
    return null;
  }
}

/** Allowlisted, so a crafted id can never reach the filesystem. Safe. */
export function readGuideSafe(id: string): string | null {
  const allowed = readdirSync(GUIDES_DIR).map((f) => f.replace(/\.json$/, ""));
  if (!allowed.includes(id)) return null;
  return readFileSync(path.join(GUIDES_DIR, `${id}.json`), "utf8");
}

/** Interpolated into a shell string. */
export function pingTool(target: string): string {
  return execSync(`ping -c 1 ${target}`).toString();
}

/** argv form: no shell, so metacharacters cannot break out. Safe. */
export function pingToolSafe(target: string): string {
  return execFileSync("ping", ["-c", "1", target]).toString();
}

/** String-concatenated SQL. */
export function findUser(db: Db, name: string): unknown {
  return db.query("SELECT id, email FROM users WHERE name = '" + name + "'");
}

/** Parameterised, so the value never reaches the statement text. Safe. */
export function findUserSafe(db: Db, name: string): unknown {
  return db.query("SELECT id, email FROM users WHERE name = $1", [name]);
}

/** Table name interpolated - no bind parameter can help here. */
export function wipeTable(db: Db, table: string): unknown {
  return db.query(`DELETE FROM ${table}`);
}

/** Attacker-controlled URL fetched server-side. */
export async function proxyUrl(url: string): Promise<string> {
  const res = await fetch(url);
  return res.text();
}

const ALLOWED_HOSTS = ["api.internal.example.com"];

/** Host allowlisted. Safe. */
export async function proxyUrlSafe(url: string): Promise<string> {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== "https:") {
    throw new Error("host not allowed");
  }
  const res = await fetch(parsed.toString());
  return res.text();
}

/** Redirect target taken straight from the query string. */
export function afterLogin(next: string): { location: string } {
  return { location: next };
}

/** Insecure PRNG for a session token: a 4-digit space is enumerable. */
export function makeToken(): string {
  return createHash("md5").update(String(Math.floor(Math.random() * 10000))).digest("hex");
}

/** Cryptographically secure. Safe. */
export function makeTokenSafe(): string {
  return randomBytes(32).toString("base64url");
}
