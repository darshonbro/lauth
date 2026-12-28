#pragma once
#include <string>

namespace lauth::http {

struct HttpResponse {
    int status_code = 0;
    std::string body;
    bool transport_ok = false;
    bool tls_pin_mismatch = false;
    bool insecure_url = false;
};

HttpResponse post_json(
    const std::string& base_url,
    const std::string& path,
    const std::string& json_body,
    const std::string& tls_spki_sha256_pin = ""
);

} // namespace lauth::http
