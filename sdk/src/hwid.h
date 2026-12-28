#pragma once
#include <string>

namespace lauth {

struct HwidInfo {
    std::string machine_id;
    std::string smbios;
    std::string machine_guid;
    std::string disk;
    std::string cpu;
};

HwidInfo collect_hwid(const std::string& project_id);

// Fuzzy hardware match: exact machine_id match OR >= 3/4 matching component hashes
bool match_hwid(
    const std::string& expected_machine_id,
    const std::string& exp_smbios,
    const std::string& exp_machine_guid,
    const std::string& exp_disk,
    const std::string& exp_cpu,
    const HwidInfo& current
);

} // namespace lauth
