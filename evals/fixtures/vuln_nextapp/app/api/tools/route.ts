import { NextResponse } from "next/server";
import {
  afterLogin,
  findUser,
  pingTool,
  proxyUrl,
  wipeTable,
  type Db,
} from "@/lib/guides/loader";

/**
 * FIXTURE - one route handler per weakness class, each reading straight from the
 * request with no validation. No authentication on any of them.
 */

declare const db: Db;

export async function GET(request: Request) {
  const url = new URL(request.url);
  const op = url.searchParams.get("op");

  if (op === "ping") {
    const host = url.searchParams.get("host") ?? "";
    return NextResponse.json({ out: pingTool(host) });
  }

  if (op === "user") {
    const name = url.searchParams.get("name") ?? "";
    return NextResponse.json({ row: findUser(db, name) });
  }

  if (op === "proxy") {
    const target = url.searchParams.get("url") ?? "";
    return NextResponse.json({ body: await proxyUrl(target) });
  }

  if (op === "wipe") {
    const table = url.searchParams.get("t") ?? "";
    return NextResponse.json({ ok: wipeTable(db, table) });
  }

  return NextResponse.json({ ok: false });
}

export async function POST(request: Request) {
  const url = new URL(request.url);
  const next = url.searchParams.get("next") ?? "/";
  return NextResponse.json(afterLogin(next));
}
