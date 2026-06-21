#include "util.h"
#include "crc32.h"
#include <algorithm>
#include <iomanip>
#include <sstream>

std::string narrow(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string r(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), r.data(), n, nullptr, nullptr);
    return r;
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring r(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), r.data(), n);
    return r;
}

std::wstring lower_w(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return s;
}

std::wstring basename_w(const std::wstring& s) {
    size_t p = s.find_last_of(L"\\/");
    return p == std::wstring::npos ? s : s.substr(p + 1);
}

uint64_t qpc_now() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

uint64_t filetime_now() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

std::string hex64(uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
    return oss.str();
}

static std::wstring quote_arg(const std::wstring& a) {
    if (a.find_first_of(L" \t\"") == std::wstring::npos) return a;
    std::wstring out = L"\"";
    unsigned slashes = 0;
    for (wchar_t c : a) {
        if (c == L'\\') { ++slashes; continue; }
        if (c == L'"') out.append(slashes * 2 + 1, L'\\');
        else out.append(slashes, L'\\');
        slashes = 0;
        out.push_back(c);
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring join_command_line(const std::vector<std::wstring>& args) {
    std::wstring r;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i) r.push_back(L' ');
        r += quote_arg(args[i]);
    }
    return r;
}

void append_bytes(std::vector<uint8_t>& out, const void* data, size_t size) {
    const auto* p = static_cast<const uint8_t*>(data);
    out.insert(out.end(), p, p + size);
}

void append_u32_string(std::vector<uint8_t>& out, const std::string& s) {
    uint32_t n = static_cast<uint32_t>(s.size());
    append_pod(out, n);
    if (n) append_bytes(out, s.data(), n);
}

uint64_t parse_u64(const std::wstring& s, bool* ok) {
    wchar_t* end = nullptr;
    int base = (s.rfind(L"0x", 0) == 0 || s.rfind(L"0X", 0) == 0) ? 16 : 10;
    uint64_t v = wcstoull(s.c_str(), &end, base);
    bool good = end && *end == 0;
    if (ok) *ok = good;
    return good ? v : 0;
}
