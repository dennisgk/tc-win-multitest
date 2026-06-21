#include <windows.h>
#include <cstdio>

int wmain() {
    wchar_t dir[MAX_PATH]{};
    wchar_t path[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"tcw", 0, path);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 1;
    const char msg[] = "tc-win-multitest file io bytes";
    DWORD done = 0;
    WriteFile(h, msg, sizeof(msg), &done, nullptr);
    SetFilePointer(h, 0, nullptr, FILE_BEGIN);
    char buf[64]{};
    ReadFile(h, buf, sizeof(buf), &done, nullptr);
    CloseHandle(h);
    DeleteFileW(path);
    return buf[0] == 't' ? 0 : 2;
}
