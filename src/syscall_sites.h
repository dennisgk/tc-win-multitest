#pragma once
#include "tcwt_format.h"
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

struct ModuleInfo {
    uint64_t id = 0;
    uint64_t base = 0;
    uint32_t size = 0;
    std::wstring path;
    bool isNtdll = false;
    bool isWin32u = false;
};

struct SyscallSiteInfo {
    TCWT_SYSCALL_SITE rec{};
    std::string name;
};

std::wstring query_module_path(HANDLE process, uint64_t base);
std::vector<SyscallSiteInfo> discover_exported_syscall_sites(HANDLE process, const ModuleInfo& module);
std::vector<SyscallSiteInfo> discover_direct_syscall_sites(HANDLE process, uint64_t moduleIdStart);
