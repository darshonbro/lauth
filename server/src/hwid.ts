import type { HwidPayload } from './types';

export interface HwidComponents {
  smbios: string;
  machine_guid: string;
  disk: string;
  cpu: string;
}

export interface HwidMatchResult {
  matched: boolean;
  exact: boolean;
  score: number;
  maxPossible: number;
}

const COMPONENT_KEYS: (keyof HwidComponents)[] = ['smbios', 'machine_guid', 'disk', 'cpu'];

export function extractComponents(hwid: HwidPayload): HwidComponents {
  return {
    smbios: hwid.smbios.toLowerCase(),
    machine_guid: hwid.machine_guid.toLowerCase(),
    disk: hwid.disk.toLowerCase(),
    cpu: hwid.cpu.toLowerCase(),
  };
}

export function countPopulatedComponents(c: HwidComponents): number {
  let count = 0;
  for (const key of COMPONENT_KEYS) {
    if (c[key].length === 64) count++;
  }
  return count;
}

/**
 * Hardened fuzzy hardware comparison:
 * - Requires >= 3 populated incoming components unless the stored baseline itself has exactly 2.
 * - Exact match on overall machine_id -> immediate match (once population requirement passes).
 * - Fuzzy match requires comparable >= 3 and score >= 3 (or 2/2 ONLY when stored baseline has 2).
 *   A 2-component incoming HWID against a 3- or 4-component baseline is always rejected.
 */
export function matchHwid(
  storedMachineId: string,
  storedComponents: HwidComponents,
  incoming: HwidPayload
): HwidMatchResult {
  const storedPopulated = countPopulatedComponents(storedComponents);
  const incomingComp = extractComponents(incoming);
  const incomingPopulated = countPopulatedComponents(incomingComp);

  if (incomingPopulated < 3 && storedPopulated !== 2) {
    return { matched: false, exact: false, score: 0, maxPossible: storedPopulated };
  }

  const incomingId = incoming.machine_id.toLowerCase();
  if (storedMachineId.toLowerCase() === incomingId) {
    return {
      matched: true,
      exact: true,
      score: incomingPopulated,
      maxPossible: Math.max(storedPopulated, incomingPopulated),
    };
  }

  let score = 0;
  let comparable = 0;

  for (const key of COMPONENT_KEYS) {
    const a = storedComponents[key]?.toLowerCase() ?? '';
    const b = incomingComp[key] ?? '';
    if (a.length === 64 && b.length === 64) {
      comparable++;
      if (a === b) {
        score++;
      }
    }
  }

  if (storedPopulated === 2) {
    const matched = comparable === 2 && score === 2;
    return { matched, exact: false, score, maxPossible: comparable };
  }

  const matched = comparable >= 3 && score >= 3;
  return {
    matched,
    exact: false,
    score,
    maxPossible: comparable,
  };
}
