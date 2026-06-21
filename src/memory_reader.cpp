#include "memory_reader.h"
#include <algorithm>

MemoryRead MemoryReader::read(uint64_t address, uint64_t size, uint64_t cap) const {
    MemoryRead r;
    r.requested = size;
    if (!process_ || !address || !size) return r;
    size_t want = static_cast<size_t>(std::min<uint64_t>(size, cap));
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(process_, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.Protect & PAGE_GUARD) r.status = ERROR_PARTIAL_COPY;
        if ((mbi.Protect & 0xff) == PAGE_NOACCESS) r.status = ERROR_NOACCESS;
    }
    r.bytes.resize(want);
    SIZE_T got = 0;
    if (!ReadProcessMemory(process_, reinterpret_cast<LPCVOID>(address), r.bytes.data(), want, &got)) {
        if (r.status == 0) r.status = GetLastError();
        r.bytes.resize(got);
    } else {
        r.bytes.resize(got);
        if (got != want) r.status = ERROR_PARTIAL_COPY;
    }
    return r;
}

bool MemoryReader::read_exact(uint64_t address, void* out, size_t size) const {
    SIZE_T got = 0;
    return ReadProcessMemory(process_, reinterpret_cast<LPCVOID>(address), out, size, &got) && got == size;
}
