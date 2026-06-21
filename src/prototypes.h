#pragma once
#include "tcwt_format.h"
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct ArgPrototype {
    std::string name;
    std::string type;
    std::string semantic;
    uint16_t direction = TCWT_ARG_IN;
    uint16_t decode_policy = TCWT_DEC_SCALAR;
    uint16_t value_kind = TCWT_VAL_U64;
    int32_t size_from_arg = -1;
};

struct SyscallPrototype {
    uint32_t id = 0;
    std::string name;
    std::vector<ArgPrototype> args;
};

class PrototypeDb {
public:
    PrototypeDb();
    const SyscallPrototype* by_name(const std::string& name) const;
    const SyscallPrototype* by_number(uint32_t number) const;
    void bind_number(uint32_t number, const std::string& name);
    bool load_text_file(const std::wstring& path, std::wstring& error);
    bool load_file(const std::wstring& path, std::wstring& error, std::string* format = nullptr);
    const std::unordered_map<std::string, SyscallPrototype>& all() const { return byName_; }
private:
    void add(SyscallPrototype p);
    std::unordered_map<std::string, SyscallPrototype> byName_;
    std::unordered_map<uint32_t, std::string> numberToName_;
};
