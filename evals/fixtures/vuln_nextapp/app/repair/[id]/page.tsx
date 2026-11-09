import { notFound } from "next/navigation";
import { readGuide } from "@/lib/guides/loader";

/**
 * FIXTURE - mirrors the real Hephaestus `app/repair/[id]/page.tsx`, but the loader it
 * calls has no allowlist, so `params.id` reaches the filesystem unfiltered.
 */

export function generateStaticParams() {
  return [{ id: "washer-front-load" }];
}

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const raw = readGuide(id);
  return { title: raw ? "Repair guide" : "Not found" };
}

async function Repair({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const raw = readGuide(id);
  if (!raw) notFound();
  return raw;
}

export default function RepairPage(props: { params: Promise<{ id: string }> }) {
  return Repair({ params: props.params });
}
