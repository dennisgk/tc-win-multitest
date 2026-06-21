#include <windows.h>

int wmain() {
    void* p = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return 1;
    DWORD oldProtect = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &oldProtect)) return 2;
    if (!VirtualFree(p, 0, MEM_RELEASE)) return 3;
    return 0;
}
