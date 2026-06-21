#include <windows.h>

int wmain() {
    HANDLE mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4096, nullptr);
    if (!mapping) return 1;
    void* view = MapViewOfFile(mapping, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 4096);
    if (!view) {
        CloseHandle(mapping);
        return 2;
    }
    static_cast<char*>(view)[0] = 's';
    UnmapViewOfFile(view);
    CloseHandle(mapping);
    return 0;
}
