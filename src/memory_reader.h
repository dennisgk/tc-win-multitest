#pragma once
#include <windows.h>
#include <cstdint>
#include <vector>

struct MemoryRead {
    std::vector<uint8_t> bytes;
    uint32_t status = 0;
    uint64_t requested = 0;
};

class MemoryReader {
public:
    explicit MemoryReader(HANDLE process) : process_(process) {}
    MemoryRead read(uint64_t address, uint64_t size, uint64_t cap) const;
    bool read_exact(uint64_t address, void* out, size_t size) const;
private:
    HANDLE process_ = nullptr;
};
