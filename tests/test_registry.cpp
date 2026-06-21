#include <windows.h>
#include <cstdio>

int wmain() {
    HKEY key = nullptr;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\tc-win-multitest\\registry-test", 0, nullptr, 0, KEY_READ | KEY_WRITE, nullptr, &key, &disp);
    if (rc != ERROR_SUCCESS) return 1;
    const wchar_t value[] = L"registry-bytes";
    rc = RegSetValueExW(key, L"Value", 0, REG_SZ, reinterpret_cast<const BYTE*>(value), sizeof(value));
    if (rc != ERROR_SUCCESS) return 2;
    wchar_t out[64]{};
    DWORD type = 0;
    DWORD bytes = sizeof(out);
    rc = RegQueryValueExW(key, L"Value", nullptr, &type, reinterpret_cast<BYTE*>(out), &bytes);
    RegCloseKey(key);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\tc-win-multitest");
    return rc == ERROR_SUCCESS && type == REG_SZ && out[0] == L'r' ? 0 : 3;
}
