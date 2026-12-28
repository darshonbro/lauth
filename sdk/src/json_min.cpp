#include "json_min.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>

namespace lauth::json {

namespace {

struct Parser {
    const std::string& s;
    size_t pos = 0;

    void skip_ws() {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
            pos++;
        }
    }

    bool parse_value(Value& out, int depth) {
        if (depth > 32) return false;
        skip_ws();
        if (pos >= s.size()) return false;
        char c = s[pos];
        if (c == '{') return parse_object(out, depth + 1);
        if (c == '[') return parse_array(out, depth + 1);
        if (c == '"') return parse_string(out);
        if (c == 't' || c == 'f') return parse_bool(out);
        if (c == 'n') return parse_null(out);
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number(out);
        return false;
    }

    bool parse_null(Value& out) {
        if (s.compare(pos, 4, "null") != 0) return false;
        pos += 4;
        out = Value{};
        out.type = Type::Null;
        return true;
    }

    bool parse_bool(Value& out) {
        if (s.compare(pos, 4, "true") == 0) {
            pos += 4;
            out = Value{};
            out.type = Type::Bool;
            out.bool_val = true;
            return true;
        }
        if (s.compare(pos, 5, "false") == 0) {
            pos += 5;
            out = Value{};
            out.type = Type::Bool;
            out.bool_val = false;
            return true;
        }
        return false;
    }

    bool parse_number(Value& out) {
        size_t start = pos;
        if (s[pos] == '-') pos++;
        if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;

        // RFC 8259: leading zero must not be followed by another digit
        if (s[pos] == '0') {
            pos++;
            if (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
        } else {
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) pos++;
        }

        bool is_float = false;
        if (pos < s.size() && s[pos] == '.') {
            is_float = true;
            pos++;
            if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) pos++;
        }
        if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
            is_float = true;
            pos++;
            if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) pos++;
            if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) pos++;
        }

        std::string num_str = s.substr(start, pos - start);
        out = Value{};
        if (is_float) {
            out.type = Type::Double;
            out.double_val = std::strtod(num_str.c_str(), nullptr);
        } else {
            out.type = Type::Int;
            out.int_val = std::strtoll(num_str.c_str(), nullptr, 10);
        }
        return true;
    }

    bool parse_raw_string(std::string& out_str) {
        if (pos >= s.size() || s[pos] != '"') return false;
        pos++;
        out_str.clear();
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= s.size()) return false;
                char esc = s[pos++];
                switch (esc) {
                    case '"': out_str.push_back('"'); break;
                    case '\\': out_str.push_back('\\'); break;
                    case '/': out_str.push_back('/'); break;
                    case 'b': out_str.push_back('\b'); break;
                    case 'f': out_str.push_back('\f'); break;
                    case 'n': out_str.push_back('\n'); break;
                    case 'r': out_str.push_back('\r'); break;
                    case 't': out_str.push_back('\t'); break;
                    case 'u': {
                        if (pos + 4 > s.size()) return false;
                        unsigned int code = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = s[pos++];
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= static_cast<unsigned int>(h - '0');
                            else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned int>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned int>(h - 'A' + 10);
                            else return false;
                        }
                        if (code < 0x80) {
                            out_str.push_back(static_cast<char>(code));
                        } else if (code < 0x800) {
                            out_str.push_back(static_cast<char>(0xC0 | (code >> 6)));
                            out_str.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        } else {
                            out_str.push_back(static_cast<char>(0xE0 | (code >> 12)));
                            out_str.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                            out_str.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        }
                        break;
                    }
                    default: return false;
                }
            } else {
                out_str.push_back(c);
            }
        }
        return false;
    }

    bool parse_string(Value& out) {
        out = Value{};
        out.type = Type::String;
        return parse_raw_string(out.str_val);
    }

    bool parse_array(Value& out, int depth) {
        pos++; // '['
        out = Value{};
        out.type = Type::Array;
        skip_ws();
        if (pos < s.size() && s[pos] == ']') {
            pos++;
            return true;
        }
        while (pos < s.size()) {
            Value elem;
            if (!parse_value(elem, depth)) return false;
            out.arr_val.push_back(std::move(elem));
            skip_ws();
            if (pos >= s.size()) return false;
            if (s[pos] == ']') {
                pos++;
                return true;
            }
            if (s[pos] != ',') return false;
            pos++;
        }
        return false;
    }

    bool parse_object(Value& out, int depth) {
        pos++; // '{'
        out = Value{};
        out.type = Type::Object;
        skip_ws();
        if (pos < s.size() && s[pos] == '}') {
            pos++;
            return true;
        }
        while (pos < s.size()) {
            skip_ws();
            std::string key;
            if (!parse_raw_string(key)) return false;
            skip_ws();
            if (pos >= s.size() || s[pos] != ':') return false;
            pos++;
            Value val;
            if (!parse_value(val, depth)) return false;
            out.obj_val[std::move(key)] = std::move(val);
            skip_ws();
            if (pos >= s.size()) return false;
            if (s[pos] == '}') {
                pos++;
                return true;
            }
            if (s[pos] != ',') return false;
            pos++;
        }
        return false;
    }
};

} // namespace

bool parse(const std::string& input, Value& out) {
    Parser p{input, 0};
    if (!p.parse_value(out, 0)) return false;
    p.skip_ws();
    return p.pos == input.size();
}

std::string escape_string(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string stringify(const Value& v) {
    switch (v.type) {
        case Type::Null: return "null";
        case Type::Bool: return v.bool_val ? "true" : "false";
        case Type::Int: return std::to_string(v.int_val);
        case Type::Double: {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.17g", v.double_val);
            return std::string(buf);
        }
        case Type::String: return escape_string(v.str_val);
        case Type::Array: {
            std::string out = "[";
            for (size_t i = 0; i < v.arr_val.size(); ++i) {
                if (i > 0) out.push_back(',');
                out += stringify(v.arr_val[i]);
            }
            out.push_back(']');
            return out;
        }
        case Type::Object: {
            std::string out = "{";
            bool first = true;
            for (const auto& kv : v.obj_val) {
                if (!first) out.push_back(',');
                first = false;
                out += escape_string(kv.first);
                out.push_back(':');
                out += stringify(kv.second);
            }
            out.push_back('}');
            return out;
        }
    }
    return "null";
}

} // namespace lauth::json
