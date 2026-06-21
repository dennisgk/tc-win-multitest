#include <windows.h>

int wmain() {
    wchar_t dir[MAX_PATH]{};
    wchar_t path[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"tcp", 0, path);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 1;
    const char secret[] = "privacy-sensitive-buffer";
    DWORD done = 0;
    WriteFile(h, secret, sizeof(secret), &done, nullptr);
    CloseHandle(h);
    return 0;
}
