#pragma once
#include <windows.h>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct Breakpoint {
    uint64_t address = 0;
    uint8_t original = 0;
    uint64_t site_id = 0;
};

class BreakpointManager {
public:
    bool install(HANDLE process, uint64_t address, uint64_t siteId, std::string* error = nullptr);
    bool restore(HANDLE process, uint64_t address);
    bool reinstall(HANDLE process, uint64_t address);
    std::vector<Breakpoint> restore_all(HANDLE process);
    std::vector<Breakpoint> list() const;
    Breakpoint* find(uint64_t address);
private:
    std::unordered_map<uint64_t, Breakpoint> bps_;
};
