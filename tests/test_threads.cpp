#include <windows.h>

static DWORD WINAPI worker(void*) {
    Sleep(10);
    return 7;
}

int wmain() {
    HANDLE h = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    if (!h) return 1;
    WaitForSingleObject(h, INFINITE);
    DWORD code = 0;
    GetExitCodeThread(h, &code);
    CloseHandle(h);
    return code == 7 ? 0 : 2;
}
