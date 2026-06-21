#include "syscall_filter.h"
#include "util.h"

static std::vector<std::wstring> split(const std::wstring& s, wchar_t sep) {
    std::vector<std::wstring> r;
    size_t start = 0;
    while (start <= s.size()) {
        size_t p = s.find(sep, start);
        if (p == std::wstring::npos) p = s.size();
        r.push_back(s.substr(start, p - start));
        start = p + 1;
    }
    return r;
}

bool SyscallFilter::parse(const std::wstring& spec, std::wstring& error) {
    all_ = spec.empty() || spec == L"all";
    numbers_.clear();
    names_.clear();
    if (all_) return true;
    for (const auto& item : split(spec, L',')) {
        if (item.empty()) continue;
        size_t dash = item.find(L'-');
        if (dash != std::wstring::npos) {
            bool ok1 = false, ok2 = false;
            uint64_t a = parse_u64(item.substr(0, dash), &ok1);
            uint64_t b = parse_u64(item.substr(dash + 1), &ok2);
            if (!ok1 || !ok2 || a > b || b > 0xfffff) { error = L"bad syscall range: " + item; return false; }
            for (uint64_t n = a; n <= b; ++n) numbers_.insert(static_cast<uint32_t>(n));
            continue;
        }
        bool ok = false;
        uint64_t n = parse_u64(item, &ok);
        if (ok) numbers_.insert(static_cast<uint32_t>(n));
        else names_.insert(narrow(item));
    }
    return true;
}

bool SyscallFilter::accepts(uint32_t number, const std::string& name) const {
    return all_ || numbers_.count(number) || (!name.empty() && names_.count(name));
}

bool SyscallFilter::accepts_name_for_site(const std::string& name) const {
    return all_ || names_.empty() || names_.count(name);
}
