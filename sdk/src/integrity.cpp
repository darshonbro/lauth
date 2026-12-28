#include "integrity.h"
#include "crypto_cng.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <vector>

#pragma comment(lib, "wintrust.lib")

namespace lauth::integrity {

namespace {

// Post-build binary seal slot stored in .rdata.
// `lauth-cli stamp-binary --in <binary>` computes SHA-256 of both:
//   - raw .text on disk (SizeOfRawData) -> expected_disk_text_sha256
//   - loaded .text in memory (min(VirtualSize, SizeOfRawData)) -> expected_mem_text_sha256
// and writes stamped_magic = 0x5345414C ("SEAL").
// Note: A determined attacker who patches the binary can still bypass local checks;
// this raises tampering cost only and is NOT a security boundary on its own.
#pragma pack(push, 1)
struct DiskIntegritySeal {
    uint8_t marker[16];
    uint32_t stamped_magic;
    uint8_t expected_disk_text_sha256[32];
    uint8_t expected_mem_text_sha256[32];
};
#pragma pack(pop)

// Marker bytes: 0x9A,0x3E,0x71,0xC4,'L','A','S','E','A','L','V','1',0xF0,0x19,0x55,0xA2
// volatile prevents MSVC from constant-folding stamped_magic == 0 at compile time.
static const volatile DiskIntegritySeal g_disk_seal = {
    {0x9A, 0x3E, 0x71, 0xC4, 0x4C, 0x41, 0x53, 0x45, 0x41, 0x4C, 0x56, 0x31, 0xF0, 0x19, 0x55, 0xA2},
    0x00000000u,
    {0},
    {0}
};

constexpr uint32_t SEAL_ACTIVE_MAGIC = 0x5345414Cu; // "SEAL"

// Locate the PE module that contains g_disk_seal (works for BOTH statically linked EXEs and lauth.dll!)
HMODULE get_self_module() {
    HMODULE hMod = nullptr;
    if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(const_cast<const DiskIntegritySeal*>(&g_disk_seal)),
            &hMod) && hMod) {
        return hMod;
    }
    return GetModuleHandleW(nullptr);
}

bool hash_in_memory_text(uint8_t out_hash[32]) {
    HMODULE hMod = get_self_module();
    if (!hMod) return false;

    const auto* base = reinterpret_cast<const uint8_t*>(hMod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0 && sec[i].Misc.VirtualSize > 0 && sec[i].SizeOfRawData > 0) {
            const uint8_t* sec_ptr = base + sec[i].VirtualAddress;
            size_t sec_len = static_cast<size_t>((std::min)(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData));
            return crypto::sha256(sec_ptr, sec_len, out_hash);
        }
    }
    return false;
}

bool hash_on_disk_text(uint8_t out_hash[32]) {
    HMODULE hMod = get_self_module();
    if (!hMod) return false;

    wchar_t mod_path[MAX_PATH * 2] = {0};
    DWORD len = GetModuleFileNameW(hMod, mod_path, MAX_PATH * 2);
    if (len == 0 || len >= MAX_PATH * 2) return false;

    std::ifstream ifs(mod_path, std::ios::binary);
    if (!ifs) return false;

    std::vector<uint8_t> pe((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (pe.size() < sizeof(IMAGE_DOS_HEADER)) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;

    size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(IMAGE_NT_HEADERS) > pe.size()) return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(pe.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    WORD num_sec = nt->FileHeader.NumberOfSections;
    if (sec_off + num_sec * sizeof(IMAGE_SECTION_HEADER) > pe.size()) return false;

    const auto* sec = reinterpret_cast<const IMAGE_SECTION_HEADER*>(pe.data() + sec_off);
    for (WORD i = 0; i < num_sec; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0 && sec[i].SizeOfRawData > 0) {
            size_t raw_ptr = sec[i].PointerToRawData;
            size_t raw_sz = sec[i].SizeOfRawData;
            if (raw_ptr + raw_sz > pe.size()) return false;
            return crypto::sha256(pe.data() + raw_ptr, raw_sz, out_hash);
        }
    }
    return false;
}

} // namespace

CodeBaseline capture_code_baseline() {
    CodeBaseline b;
    b.seal_active = (g_disk_seal.stamped_magic == SEAL_ACTIVE_MAGIC);
    return b;
}

bool verify_seal_values(
    uint32_t stamped_magic,
    const uint8_t expected_disk_sha256[32],
    const uint8_t expected_mem_sha256[32]
) {
    // [2] Fail CLOSED: unstamped binaries or zeroed stamped_magic MUST return false!
    if (stamped_magic != SEAL_ACTIVE_MAGIC) {
        return false;
    }

    uint8_t actual_mem[32] = {0};
    if (!hash_in_memory_text(actual_mem)) {
        return false;
    }
    if (!crypto::constant_time_eq(actual_mem, expected_mem_sha256, 32)) {
        return false;
    }

    uint8_t actual_disk[32] = {0};
    if (!hash_on_disk_text(actual_disk)) {
        return false;
    }
    if (!crypto::constant_time_eq(actual_disk, expected_disk_sha256, 32)) {
        return false;
    }

    return true;
}

bool verify_code_integrity(const CodeBaseline& /*baseline*/) {
    uint32_t magic = g_disk_seal.stamped_magic;
    uint8_t exp_disk[32];
    uint8_t exp_mem[32];
    for (int i = 0; i < 32; ++i) {
        exp_disk[i] = g_disk_seal.expected_disk_text_sha256[i];
        exp_mem[i] = g_disk_seal.expected_mem_text_sha256[i];
    }
    return verify_seal_values(magic, exp_disk, exp_mem);
}

bool verify_authenticode_signature() {
    HMODULE hMod = get_self_module();
    if (!hMod) return false;

    wchar_t mod_path[MAX_PATH * 2] = {0};
    DWORD len = GetModuleFileNameW(hMod, mod_path, MAX_PATH * 2);
    if (len == 0 || len >= MAX_PATH * 2) return false;

    WINTRUST_FILE_INFO file_info = {};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = mod_path;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wt = {};
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_info;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(nullptr, &policy, &wt);
    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &wt);

    return status == ERROR_SUCCESS;
}

bool detect_debugger_or_stepping() {
    if (IsDebuggerPresent()) {
        return true;
    }

    BOOL remote_dbg = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote_dbg) && remote_dbg) {
        return true;
    }

    // NtQueryInformationProcess checks (ProcessDebugPort = 7, ProcessDebugFlags = 31)
    // Deterministic OS kernel state -> zero VM timing false positives.
    using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        auto nt_query = reinterpret_cast<NtQueryInformationProcessFn>(
            GetProcAddress(hNtdll, "NtQueryInformationProcess")
        );
        if (nt_query) {
            DWORD_PTR debug_port = 0;
            if (nt_query(GetCurrentProcess(), 7 /* ProcessDebugPort */, &debug_port, sizeof(debug_port), nullptr) == 0 &&
                debug_port != 0) {
                return true;
            }
            DWORD debug_flags = 1;
            if (nt_query(GetCurrentProcess(), 31 /* ProcessDebugFlags */, &debug_flags, sizeof(debug_flags), nullptr) == 0 &&
                debug_flags == 0) {
                return true;
            }
        }
    }

    // Hardware breakpoint registers check (DR0-DR3)
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
            return true;
        }
    }

    return false;
}

} // namespace lauth::integrity
