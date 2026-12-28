#pragma once
#include <cstdint>
#include <string>

namespace lauth::storage {

struct VaultRecord {
    std::string payload;
    std::string signature;
    std::string asset_key;
    std::string feature_config; // JSON text (defaults to "{}")
    int64_t last_seen_time = 0;
};

// DPAPI-encrypted vault storage (machine/user-bound + project entropy)
bool save_vault(const std::string& project_id, const std::string& plaintext_json);
bool load_vault(const std::string& project_id, std::string& out_plaintext_json);
// F7: Structured vault record; strips asset_key to "" when persist_asset_key is false
bool save_vault_record(const std::string& project_id, const VaultRecord& record, bool persist_asset_key);
bool load_vault_record(const std::string& project_id, VaultRecord& out_record);
bool clear_vault(const std::string& project_id);

// Anti-rollback monotonic watermark stored via DPAPI in HKCU registry
int64_t load_time_watermark(const std::string& project_id);
bool update_time_watermark(const std::string& project_id, int64_t timestamp_sec);

} // namespace lauth::storage
