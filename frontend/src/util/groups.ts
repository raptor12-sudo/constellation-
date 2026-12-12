import type { Device } from "../types";
import { isOnline, isUnhealthy } from "./format";

/** A Docker Compose project with at least two containers, shown as one node. */
export interface ComposeGroup {
  id: string; // "group:<project>"
  project: string;
  members: Device[];
  running: number;
  unhealthy: boolean;
}

const PREFIX = "group:";
const KEY = "constellation.expanded.v1";

export const isGroupId = (id: string | null): id is string =>
  !!id && id.startsWith(PREFIX);
export const groupIdOf = (project: string): string => `${PREFIX}${project}`;

export function projectOf(d: Device): string | null {
  const p = d.kind === "container" ? d.meta?.compose_project : null;
  return typeof p === "string" && p ? p : null;
}

/** Groups containers by compose project; single-container projects stay plain devices. */
export function composeGroups(devices: Device[]): Map<string, ComposeGroup> {
  const by = new Map<string, Device[]>();
  for (const d of devices) {
    const p = projectOf(d);
    if (p) by.set(p, [...(by.get(p) ?? []), d]);
  }
  const out = new Map<string, ComposeGroup>();
  for (const [project, members] of by) {
    if (members.length < 2) continue;
    members.sort((a, b) =>
      String(a.meta?.compose_service ?? a.name).localeCompare(
        String(b.meta?.compose_service ?? b.name),
      ),
    );
    const id = groupIdOf(project);
    out.set(id, {
      id,
      project,
      members,
      running: members.filter(isOnline).length,
      unhealthy: members.some(isUnhealthy),
    });
  }
  return out;
}

/** Group containing `deviceId`, if any. */
export function groupOfDevice(
  groups: Map<string, ComposeGroup>,
  deviceId: string,
): ComposeGroup | undefined {
  for (const g of groups.values())
    if (g.members.some((m) => m.id === deviceId)) return g;
  return undefined;
}

export function loadExpanded(): Set<string> {
  try {
    const raw = JSON.parse(window.localStorage.getItem(KEY) ?? "[]") as unknown;
    return new Set(
      Array.isArray(raw)
        ? raw.filter((x): x is string => typeof x === "string")
        : [],
    );
  } catch {
    return new Set();
  }
}

export function saveExpanded(s: Set<string>): void {
  try {
    window.localStorage.setItem(KEY, JSON.stringify([...s]));
  } catch {
    /* storage full or disabled */
  }
}
