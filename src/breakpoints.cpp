#include "breakpoints.h"
#include <string>

bool BreakpointManager::install(HANDLE process, uint64_t address, uint64_t siteId, std::string* error) {
    if (bps_.count(address)) return true;
    uint8_t old = 0, cc = 0xcc;
    SIZE_T n = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), &old, 1, &n) || n != 1) {
        if (error) *error = "ReadProcessMemory for breakpoint failed";
        return false;
    }
    if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &cc, 1, &n) || n != 1) {
        if (error) *error = "WriteProcessMemory for breakpoint failed";
        return false;
    }
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), 1);
    bps_[address] = Breakpoint{address, old, siteId};
    return true;
}

bool BreakpointManager::restore(HANDLE process, uint64_t address) {
    auto it = bps_.find(address);
    if (it == bps_.end()) return false;
    SIZE_T n = 0;
    bool ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &it->second.original, 1, &n) && n == 1;
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), 1);
    return ok;
}

bool BreakpointManager::reinstall(HANDLE process, uint64_t address) {
    auto it = bps_.find(address);
    if (it == bps_.end()) return false;
    uint8_t cc = 0xcc;
    SIZE_T n = 0;
    bool ok = WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &cc, 1, &n) && n == 1;
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), 1);
    return ok;
}

std::vector<Breakpoint> BreakpointManager::restore_all(HANDLE process) {
    std::vector<Breakpoint> restored;
    for (const auto& [address, bp] : bps_) {
        SIZE_T n = 0;
        if (WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), &bp.original, 1, &n) && n == 1) {
            FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address), 1);
            restored.push_back(bp);
        }
    }
    return restored;
}

std::vector<Breakpoint> BreakpointManager::list() const {
    std::vector<Breakpoint> out;
    out.reserve(bps_.size());
    for (const auto& [_, bp] : bps_) out.push_back(bp);
    return out;
}

Breakpoint* BreakpointManager::find(uint64_t address) {
    auto it = bps_.find(address);
    return it == bps_.end() ? nullptr : &it->second;
}
