import { NextResponse } from "next/server";
import {
  afterLoginSafe,
  findUserSafe,
  pingToolSafe,
  proxyUrlSafe,
  readGuideConfined,
  readGuideSafe,
  wipeTableSafe,
  type Db,
} from "@/lib/guides/loader";

/**
 * FIXTURE - the defended counterpart of `vuln_nextapp/app/api/tools/route.ts`.
 * Every handler validates before it reaches a sink.
 */

declare const db: Db;

function requireSession(request: Request): boolean {
  return Boolean(request.headers.get("authorization"));
}

export async function GET(request: Request) {
  if (!requireSession(request)) {
    return new NextResponse("unauthorized", { status: 401 });
  }
  const url = new URL(request.url);
  const op = url.searchParams.get("op");

  if (op === "guide") {
    return NextResponse.json({ body: readGuideSafe(url.searchParams.get("id") ?? "") });
  }
  if (op === "guide2") {
    // The other correct shape for this control: canonicalise, then confine by prefix.
    return NextResponse.json({ body: readGuideConfined(url.searchParams.get("id") ?? "") });
  }
  if (op === "ping") {
    return NextResponse.json({ out: pingToolSafe(url.searchParams.get("host") ?? "") });
  }
  if (op === "user") {
    return NextResponse.json({ row: findUserSafe(db, url.searchParams.get("name") ?? "") });
  }
  if (op === "proxy") {
    return NextResponse.json({ body: await proxyUrlSafe(url.searchParams.get("url") ?? "") });
  }
  if (op === "wipe") {
    return NextResponse.json({ ok: wipeTableSafe(db, url.searchParams.get("t") ?? "") });
  }
  return NextResponse.json({ ok: false });
}

export async function POST(request: Request) {
  if (!requireSession(request)) {
    return new NextResponse("unauthorized", { status: 401 });
  }
  const url = new URL(request.url);
  return NextResponse.json(afterLoginSafe(url.searchParams.get("next") ?? "/"));
}
