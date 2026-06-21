#include <windows.h>
#include <cstdio>
#include <vector>

struct WorkerArgs {
    HANDLE eventHandle;
    LONG* ready;
};

static DWORD WINAPI worker_proc(void* param) {
    auto* args = static_cast<WorkerArgs*>(param);
    InterlockedIncrement(args->ready);
    WaitForSingleObject(args->eventHandle, INFINITE);
    for (int i = 0; i < 200; ++i) {
        HANDLE h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (h) {
            SetEvent(h);
            WaitForSingleObject(h, 0);
            CloseHandle(h);
        }
        Sleep(0);
    }
    return 0;
}

int wmain() {
    constexpr int kThreads = 8;
    HANDLE start = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!start) return 2;
    LONG ready = 0;
    WorkerArgs args{start, &ready};
    std::vector<HANDLE> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        HANDLE t = CreateThread(nullptr, 0, worker_proc, &args, 0, nullptr);
        if (t) threads.push_back(t);
    }
    while (ready < static_cast<LONG>(threads.size())) Sleep(1);
    SetEvent(start);
    if (!threads.empty()) WaitForMultipleObjects(static_cast<DWORD>(threads.size()), threads.data(), TRUE, INFINITE);
    for (HANDLE t : threads) CloseHandle(t);
    CloseHandle(start);
    std::wprintf(L"concurrent syscalls done\n");
    return 0;
}
