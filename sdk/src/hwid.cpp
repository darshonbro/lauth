#include "hwid.h"
#include "crypto_cng.h"
#include "obfstr.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <intrin.h>

#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace lauth {

namespace {

std::string sha256_salted(const std::string& project_id, const char* tag, const std::string& raw) {
    if (raw.empty()) return "";
    std::string input = project_id + ":" + tag + ":" + raw;
    uint8_t digest[32] = {0};
    if (!crypto::sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest)) {
        return "";
    }
    return crypto::to_hex(digest, 32);
}

std::string trim_ascii(std::string s) {
    size_t start = 0;
    while (start < s.size() && (static_cast<unsigned char>(s[start]) <= 0x20)) start++;
    size_t end = s.size();
    while (end > start && (static_cast<unsigned char>(s[end - 1]) <= 0x20)) end--;
    return s.substr(start, end - start);
}

// Parse SMBIOS Type 1 (System Information) 16-byte UUID via GetSystemFirmwareTable('RSMB')
std::string read_smbios_uuid() {
    constexpr DWORD RSMB = 0x52534D42; // 'RSMB'
    UINT needed = GetSystemFirmwareTable(RSMB, 0, nullptr, 0);
    if (needed >= 16 && needed <= 1024 * 1024) {
        std::vector<uint8_t> buf(needed);
        if (GetSystemFirmwareTable(RSMB, 0, buf.data(), needed) == needed) {
            // RawSMBIOSData header is 8 bytes: Used20CallingMethod(1), Major(1), Minor(1), DmiRev(1), Length(4)
            size_t pos = 8;
            while (pos + 4 <= buf.size()) {
                uint8_t type = buf[pos];
                uint8_t length = buf[pos + 1];
                if (length < 4 || pos + length > buf.size()) break;

                if (type == 1 && length >= 24) {
                    const uint8_t* u = buf.data() + pos + 8;
                    bool all_zero = true, all_ff = true;
                    for (int i = 0; i < 16; ++i) {
                        if (u[i] != 0x00) all_zero = false;
                        if (u[i] != 0xFF) all_ff = false;
                    }
                    if (!all_zero && !all_ff) {
                        char hex[40];
                        std::snprintf(
                            hex, sizeof(hex),
                            "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                            u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                        );
                        return std::string(hex);
                    }
                }
                if (type == 127) break; // End-of-table

                // Skip string-set terminated by double NUL
                size_t next = pos + length;
                while (next + 1 < buf.size() && !(buf[next] == 0 && buf[next + 1] == 0)) {
                    next++;
                }
                pos = next + 2;
            }
        }
    }

    // Fallback: Windows HardwareConfig LastConfig GUID
    char guid[128] = {0};
    DWORD size = sizeof(guid);
    std::string subk = LAUTH_STR("SYSTEM\\HardwareConfig");
    std::string valn = LAUTH_STR("LastConfig");
    if (RegGetValueA(
            HKEY_LOCAL_MACHINE,
            subk.c_str(),
            valn.c_str(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            nullptr, guid, &size) == ERROR_SUCCESS) {
        return trim_ascii(std::string(guid));
    }
    return "";
}

std::string read_machine_guid() {
    char buf[128] = {0};
    DWORD size = sizeof(buf);
    std::string subk = LAUTH_STR("SOFTWARE\\Microsoft\\Cryptography");
    std::string valn = LAUTH_STR("MachineGuid");
    if (RegGetValueA(
            HKEY_LOCAL_MACHINE,
            subk.c_str(),
            valn.c_str(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            nullptr, buf, &size) == ERROR_SUCCESS) {
        return trim_ascii(std::string(buf));
    }
    return "";
}

std::string read_disk_serial() {
    // 1. Try querying physical disk descriptor (often succeeds without elevation on Windows 10/11)
    std::string dev = LAUTH_STR("\\\\.\\PhysicalDrive0");
    HANDLE hDrive = CreateFileA(
        dev.c_str(),
        0, // query-only metadata access (no admin required for StorageDeviceProperty)
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr
    );

    std::string phys_serial;
    if (hDrive != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY query = {};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        std::vector<uint8_t> out(1024, 0);
        DWORD bytes_returned = 0;
        if (DeviceIoControl(
                hDrive,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query, sizeof(query),
                out.data(), static_cast<DWORD>(out.size()),
                &bytes_returned, nullptr)) {
            auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(out.data());
            if (desc->SerialNumberOffset > 0 && desc->SerialNumberOffset < bytes_returned) {
                const char* s = reinterpret_cast<const char*>(out.data() + desc->SerialNumberOffset);
                phys_serial = trim_ascii(std::string(s));
            }
        }
        CloseHandle(hDrive);
    }

    if (!phys_serial.empty()) {
        return "PHYS:" + phys_serial;
    }

    // 2. Fallback: System drive NTFS/volume serial number
    char sys_dir[MAX_PATH] = {0};
    char root_path[4] = "C:\\";
    if (GetSystemDirectoryA(sys_dir, MAX_PATH) >= 3) {
        root_path[0] = sys_dir[0];
    }
    DWORD vol_serial = 0;
    if (GetVolumeInformationA(root_path, nullptr, 0, &vol_serial, nullptr, nullptr, nullptr, 0)) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "VOL:%08lX", vol_serial);
        return std::string(buf);
    }
    return "";
}

std::string read_cpu_fingerprint() {
    int info[4] = {0};
    __cpuid(info, 0);
    char vendor[13] = {0};
    std::memcpy(vendor + 0, &info[1], 4);
    std::memcpy(vendor + 4, &info[3], 4);
    std::memcpy(vendor + 8, &info[2], 4);

    __cpuid(info, 1);
    uint32_t sig = static_cast<uint32_t>(info[0]);

    char brand[49] = {0};
    __cpuid(info, static_cast<int>(0x80000000));
    if (static_cast<uint32_t>(info[0]) >= 0x80000004) {
        __cpuid(reinterpret_cast<int*>(brand + 0), static_cast<int>(0x80000002));
        __cpuid(reinterpret_cast<int*>(brand + 16), static_cast<int>(0x80000003));
        __cpuid(reinterpret_cast<int*>(brand + 32), static_cast<int>(0x80000004));
    }

    char out[128];
    std::snprintf(out, sizeof(out), "%s|%08X|%s", vendor, sig, trim_ascii(std::string(brand)).c_str());
    return std::string(out);
}

} // namespace

HwidInfo collect_hwid(const std::string& project_id) {
    HwidInfo h;
    h.smbios = sha256_salted(project_id, "smbios", read_smbios_uuid());
    h.machine_guid = sha256_salted(project_id, "mguid", read_machine_guid());
    h.disk = sha256_salted(project_id, "disk", read_disk_serial());
    h.cpu = sha256_salted(project_id, "cpu", read_cpu_fingerprint());

    std::string combined = h.smbios + "|" + h.machine_guid + "|" + h.disk + "|" + h.cpu;
    uint8_t digest[32] = {0};
    crypto::sha256(reinterpret_cast<const uint8_t*>(combined.data()), combined.size(), digest);
    h.machine_id = crypto::to_hex(digest, 32);
    return h;
}

bool match_hwid(
    const std::string& expected_machine_id,
    const std::string& exp_smbios,
    const std::string& exp_machine_guid,
    const std::string& exp_disk,
    const std::string& exp_cpu,
    const HwidInfo& current
) {
    const std::string exp_arr[4] = {exp_smbios, exp_machine_guid, exp_disk, exp_cpu};
    const std::string cur_arr[4] = {current.smbios, current.machine_guid, current.disk, current.cpu};

    int stored_pop = 0;
    int incoming_pop = 0;
    int score = 0;
    int non_cpu_score = 0;
    int comparable = 0;
    bool cpu_both = (exp_arr[3].size() == 64 && cur_arr[3].size() == 64);

    for (int i = 0; i < 4; ++i) {
        bool e_ok = (exp_arr[i].size() == 64);
        bool c_ok = (cur_arr[i].size() == 64);
        if (e_ok) stored_pop++;
        if (c_ok) incoming_pop++;
        if (e_ok && c_ok) {
            comparable++;
            if (exp_arr[i] == cur_arr[i]) {
                score++;
                if (i < 3) non_cpu_score++;
            }
        }
    }

    if (incoming_pop < 3 && stored_pop != 2) return false;
    // F5a: cpu is non-unique across same-CPU machines; require >= 2 matching non-CPU components
    if (cpu_both && non_cpu_score < 2) return false;

    if (!expected_machine_id.empty() && expected_machine_id == current.machine_id) {
        return true;
    }

    if (stored_pop == 2) return comparable == 2 && score == 2 && (!cpu_both || non_cpu_score >= 2);
    return comparable >= 3 && score >= 3 && (!cpu_both || non_cpu_score >= 2);
}

} // namespace lauth
