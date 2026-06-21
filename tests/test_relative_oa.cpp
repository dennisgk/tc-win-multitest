#include <windows.h>
#include <winternl.h>

using NtCreateFileFn = NTSTATUS (NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

int wmain() {
    wchar_t dir[MAX_PATH]{};
    wchar_t rootPath[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"tcr", 0, rootPath);
    DeleteFileW(rootPath);
    CreateDirectoryW(rootPath, nullptr);
    HANDLE root = CreateFileW(rootPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_DIRECTORY, nullptr);
    if (root == INVALID_HANDLE_VALUE) return 1;
    auto fn = reinterpret_cast<NtCreateFileFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (!fn) return 2;
    wchar_t relativeName[] = L"relative.txt";
    UNICODE_STRING name{};
    name.Buffer = relativeName;
    name.Length = static_cast<USHORT>(wcslen(relativeName) * sizeof(wchar_t));
    name.MaximumLength = name.Length + sizeof(wchar_t);
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, root, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE file = nullptr;
    NTSTATUS st = fn(&file, GENERIC_READ | GENERIC_WRITE | DELETE, &oa, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE, nullptr, 0);
    if (file) CloseHandle(file);
    CloseHandle(root);
    RemoveDirectoryW(rootPath);
    return st >= 0 ? 0 : 3;
}
