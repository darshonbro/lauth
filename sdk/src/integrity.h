#pragma once
#include <cstdint>

namespace lauth::integrity {

struct CodeBaseline {
    bool seal_active = false;
};

// Inspect whether the build-time DiskIntegritySeal is active in this module
CodeBaseline capture_code_baseline();

// Fail-closed PE .text integrity verification:
//   1. Requires stamped_magic == SEAL_ACTIVE_MAGIC (returns false if unstamped or zeroed!)
//   2. Verifies loaded in-memory .text bytes against build-time expected_mem_text_sha256
//   3. Verifies on-disk module .text raw bytes against build-time expected_disk_text_sha256
// Note: A determined binary patcher can still patch out the check itself; this raises
// reverse-engineering effort only and does not replace server-side /api/compute gating.
bool verify_code_integrity(const CodeBaseline& baseline);

// Internal helper exposed for unit testing fail-closed seal validation
bool verify_seal_values(
    uint32_t stamped_magic,
    const uint8_t expected_disk_sha256[32],
    const uint8_t expected_mem_sha256[32]
);

// Verify Windows Authenticode signature of the running executable via WinVerifyTrust
bool verify_authenticode_signature();

// VM-safe kernel & hardware-breakpoint debugger checks (no wall-clock QPC/RDTSC false positives)
bool detect_debugger_or_stepping();

} // namespace lauth::integrity
