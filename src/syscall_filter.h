#pragma once
#include <cstdint>
#include <set>
#include <string>

class SyscallFilter {
public:
    bool parse(const std::wstring& spec, std::wstring& error);
    bool accepts(uint32_t number, const std::string& name) const;
    bool accepts_name_for_site(const std::string& name) const;
private:
    bool all_ = true;
    std::set<uint32_t> numbers_;
    std::set<std::string> names_;
};
