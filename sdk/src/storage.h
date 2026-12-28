#pragma once
#include <cstdint>
#include <string>

namespace lauth::storage {

// DPAPI-encrypted vault storage (machine/user-bound + project entropy)
bool save_vault(const std::string& project_id, const std::string& plaintext_json);
bool load_vault(const std::string& project_id, std::string& out_plaintext_json);
bool clear_vault(const std::string& project_id);

// Anti-rollback monotonic watermark stored via DPAPI in HKCU registry
int64_t load_time_watermark(const std::string& project_id);
bool update_time_watermark(const std::string& project_id, int64_t timestamp_sec);

} // namespace lauth::storage
