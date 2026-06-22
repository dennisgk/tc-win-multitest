#include "syscall_sites.h"
#include "memory_reader.h"
#include "util.h"
#include <algorithm>
#include <cstdio>

std::wstring query_module_path(HANDLE process, uint64_t base) {
    (void)process;
    (void)base;
    return L"";
}

static bool is_exec_protect(DWORD p) {
    p &= 0xff;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

std::vector<SyscallSiteInfo> discover_exported_syscall_sites(HANDLE process, const ModuleInfo& module) {
    std::vector<SyscallSiteInfo> out;
    MemoryReader mr(process);
    IMAGE_DOS_HEADER dos{};
    if (!mr.read_exact(module.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return out;
    IMAGE_NT_HEADERS64 nt{};
    if (!mr.read_exact(module.base + static_cast<uint32_t>(dos.e_lfanew), &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return out;
    auto dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return out;
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!mr.read_exact(module.base + dir.VirtualAddress, &exp, sizeof(exp))) return out;
    std::vector<uint32_t> names(exp.NumberOfNames), funcs(exp.NumberOfFunctions);
    std::vector<uint16_t> ords(exp.NumberOfNames);
    if (!mr.read_exact(module.base + exp.AddressOfNames, names.data(), names.size() * sizeof(uint32_t))) return out;
    if (!mr.read_exact(module.base + exp.AddressOfNameOrdinals, ords.data(), ords.size() * sizeof(uint16_t))) return out;
    if (!mr.read_exact(module.base + exp.AddressOfFunctions, funcs.data(), funcs.size() * sizeof(uint32_t))) return out;
    uint64_t sid = module.id * 100000;
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        char nb[256]{};
        if (!mr.read_exact(module.base + names[i], nb, sizeof(nb) - 1)) continue;
        std::string name(nb);
        if (!(name.rfind("Nt", 0) == 0 || name.rfind("Zw", 0) == 0)) continue;
        uint16_t ord = ords[i];
        if (ord >= funcs.size()) continue;
        uint32_t rva = funcs[ord];
        uint8_t stub[32]{};
        if (!mr.read_exact(module.base + rva, stub, sizeof(stub))) continue;
        for (int off = 0; off <= 16; ++off) {
            if (stub[off] == 0x4c && stub[off + 1] == 0x8b && stub[off + 2] == 0xd1 && stub[off + 3] == 0xb8 &&
                off + 10 < static_cast<int>(sizeof(stub))) {
                uint32_t num = 0;
                memcpy(&num, &stub[off + 4], 4);
                int syscallOff = -1;
                for (int j = off + 8; j + 1 < static_cast<int>(sizeof(stub)); ++j) {
                    if (stub[j] == 0x0f && stub[j + 1] == 0x05) { syscallOff = j; break; }
                }
                if (syscallOff < 0) continue;
                if (num == 15) {
                    fprintf(stderr,
                            "[syscall_sites] name=%s num=%u module.base=0x%llx exported_rva=0x%x off=%d "
                            "syscallOff=0x%x computed_address=0x%llx computed_module_offset=0x%x "
                            "stub[0..7]=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                            name.c_str(), num,
                            static_cast<unsigned long long>(module.base),
                            rva, off, syscallOff,
                            static_cast<unsigned long long>(module.base + rva + syscallOff),
                            rva + syscallOff,
                            stub[0], stub[1], stub[2], stub[3], stub[4], stub[5], stub[6], stub[7]);
                    fflush(stderr);
                }
                SyscallSiteInfo s{};
                s.name = name.rfind("Zw", 0) == 0 ? "Nt" + name.substr(2) : name;
                s.rec.site_id = ++sid;
                s.rec.address = module.base + rva + syscallOff;
                s.rec.module_id = module.id;
                s.rec.module_offset = rva + syscallOff;
                s.rec.syscall_number = num;
                s.rec.syscall_namespace = module.isWin32u ? TCWT_NS_WIN32U_GUI : TCWT_NS_NTDLL_NATIVE;
                s.rec.site_kind = module.isWin32u ? 2 : 1;
                s.rec.confidence = 100;
                s.rec.bytes_len = 16;
                memcpy(s.rec.original_bytes, stub + off, 16);
                out.push_back(s);
                break;
            }
        }
    }
    return out;
}

std::vector<SyscallSiteInfo> discover_direct_syscall_sites(HANDLE process, uint64_t moduleIdStart) {
    std::vector<SyscallSiteInfo> out;
    uint8_t* p = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t siteId = moduleIdStart * 1000000;
    while (VirtualQueryEx(process, p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        auto base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        if (mbi.State == MEM_COMMIT && is_exec_protect(mbi.Protect) && mbi.RegionSize < 64 * 1024 * 1024) {
            MemoryReader mr(process);
            auto r = mr.read(base, mbi.RegionSize, mbi.RegionSize);
            for (size_t i = 0; i + 1 < r.bytes.size(); ++i) {
                if (r.bytes[i] == 0x0f && r.bytes[i + 1] == 0x05) {
                    uint32_t num = 0xffffffffu;
                    uint16_t confidence = 35;
                    for (size_t back = 1; back <= 12 && i >= back + 4; ++back) {
                        if (r.bytes[i - back] == 0xb8) {
                            memcpy(&num, &r.bytes[i - back + 1], 4);
                            confidence = 70;
                            break;
                        }
                    }
                    SyscallSiteInfo s{};
                    s.rec.site_id = ++siteId;
                    s.rec.address = base + i;
                    s.rec.module_id = 0;
                    s.rec.module_offset = 0;
                    s.rec.syscall_number = num;
                    s.rec.syscall_namespace = TCWT_NS_DIRECT;
                    s.rec.site_kind = 3;
                    s.rec.confidence = confidence;
                    s.rec.bytes_len = 16;
                    size_t start = i > 8 ? i - 8 : 0;
                    memcpy(s.rec.original_bytes, r.bytes.data() + start, std::min<size_t>(16, r.bytes.size() - start));
                    out.push_back(s);
                }
            }
        }
        p = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (reinterpret_cast<uint64_t>(p) <= base) break;
    }
    return out;
}
