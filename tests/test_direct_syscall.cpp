#include <windows.h>
#include <cstdint>
#include <cstring>

using NtDelayExecutionFn = LONG (NTAPI*)(BOOLEAN, PLARGE_INTEGER);
using DirectDelayFn = LONG (NTAPI*)(BOOLEAN, PLARGE_INTEGER);

int wmain() {
    auto ntDelay = reinterpret_cast<uint8_t*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtDelayExecution"));
    if (!ntDelay) return 1;
    uint32_t number = 0;
    for (int i = 0; i < 32; ++i) {
        if (ntDelay[i] == 0xb8) {
            memcpy(&number, ntDelay + i + 1, sizeof(number));
            break;
        }
    }
    if (!number) return 2;
    uint8_t code[] = {
        0x4c, 0x8b, 0xd1,
        0xb8, 0, 0, 0, 0,
        0x0f, 0x05,
        0xc3
    };
    memcpy(code + 4, &number, sizeof(number));
    void* mem = VirtualAlloc(nullptr, sizeof(code), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mem) return 3;
    memcpy(mem, code, sizeof(code));
    DWORD oldProtect = 0;
    if (!VirtualProtect(mem, sizeof(code), PAGE_EXECUTE_READ, &oldProtect)) return 4;
    LARGE_INTEGER interval{};
    interval.QuadPart = -10000;
    LONG st = reinterpret_cast<DirectDelayFn>(mem)(FALSE, &interval);
    VirtualFree(mem, 0, MEM_RELEASE);
    return st >= 0 ? 0 : 5;
}
