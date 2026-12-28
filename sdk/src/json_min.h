#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace lauth::json {

enum class Type { Null, Bool, Int, Double, String, Array, Object };

struct Value {
    Type type = Type::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    double double_val = 0.0;
    std::string str_val;
    std::vector<Value> arr_val;
    std::map<std::string, Value> obj_val;

    bool is_object() const { return type == Type::Object; }
    bool is_array() const { return type == Type::Array; }
    bool is_string() const { return type == Type::String; }
    bool is_int() const { return type == Type::Int; }
    bool is_bool() const { return type == Type::Bool; }

    const Value* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj_val.find(key);
        return (it != obj_val.end()) ? &it->second : nullptr;
    }

    std::string get_string(const std::string& key, const std::string& fallback = "") const {
        const Value* v = get(key);
        return (v && v->is_string()) ? v->str_val : fallback;
    }

    int64_t get_int(const std::string& key, int64_t fallback = 0) const {
        const Value* v = get(key);
        if (!v) return fallback;
        if (v->type == Type::Int) return v->int_val;
        if (v->type == Type::Double) return static_cast<int64_t>(v->double_val);
        return fallback;
    }

    bool get_bool(const std::string& key, bool fallback = false) const {
        const Value* v = get(key);
        return (v && v->is_bool()) ? v->bool_val : fallback;
    }
};

bool parse(const std::string& input, Value& out);
std::string escape_string(const std::string& s);
std::string stringify(const Value& v);

} // namespace lauth::json
