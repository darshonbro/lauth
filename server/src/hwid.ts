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
const NON_CPU_KEYS: (keyof HwidComponents)[] = ['smbios', 'machine_guid', 'disk'];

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
 * Hardened fuzzy hardware comparison (F5):
 * - Exact component keys from sdk/src/hwid.cpp: smbios, machine_guid, disk, cpu.
 * - Requires >= 3 populated incoming components unless the stored baseline itself has exactly 2.
 * - Because `cpu` (vendor|sig|brand) is non-unique across same-CPU machines, whenever `cpu` is
 *   present on both sides, a match requires at least 2 OTHER (non-CPU) matching components
 *   (`score >= 3 && nonCpuScore >= 2`).
 * - Exact machine_id match is accepted once the population and non-CPU guards pass.
 * - 2/2 match is permitted ONLY against a 2-component non-CPU baseline (never against 3/4-component).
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

  let score = 0;
  let nonCpuScore = 0;
  let comparable = 0;
  const cpuBothPresent =
    (storedComponents.cpu?.length ?? 0) === 64 && incomingComp.cpu.length === 64;

  for (const key of COMPONENT_KEYS) {
    const a = storedComponents[key]?.toLowerCase() ?? '';
    const b = incomingComp[key] ?? '';
    if (a.length === 64 && b.length === 64) {
      comparable++;
      if (a === b) {
        score++;
        if (NON_CPU_KEYS.includes(key)) {
          nonCpuScore++;
        }
      }
    }
  }

  if (cpuBothPresent && nonCpuScore < 2) {
    return { matched: false, exact: false, score, maxPossible: comparable };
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

  if (storedPopulated === 2) {
    const matched = comparable === 2 && score === 2 && (!cpuBothPresent || nonCpuScore >= 2);
    return { matched, exact: false, score, maxPossible: comparable };
  }

  const matched = comparable >= 3 && score >= 3 && (!cpuBothPresent || nonCpuScore >= 2);
  return {
    matched,
    exact: false,
    score,
    maxPossible: comparable,
  };
}
