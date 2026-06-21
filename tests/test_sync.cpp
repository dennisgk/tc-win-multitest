#include <windows.h>

int wmain() {
    HANDLE eventHandle = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE semaphoreHandle = CreateSemaphoreW(nullptr, 0, 2, nullptr);
    HANDLE mutexHandle = CreateMutexW(nullptr, FALSE, nullptr);
    HANDLE timerHandle = CreateWaitableTimerW(nullptr, TRUE, nullptr);
    if (!eventHandle || !semaphoreHandle || !mutexHandle || !timerHandle) return 1;
    LARGE_INTEGER due{};
    due.QuadPart = -10000;
    SetEvent(eventHandle);
    ReleaseSemaphore(semaphoreHandle, 1, nullptr);
    SetWaitableTimer(timerHandle, &due, 0, nullptr, nullptr, FALSE);
    HANDLE waits[] = { eventHandle, semaphoreHandle, mutexHandle, timerHandle };
    DWORD rc = WaitForMultipleObjects(4, waits, TRUE, 1000);
    if (rc == WAIT_OBJECT_0) ReleaseMutex(mutexHandle);
    CloseHandle(timerHandle);
    CloseHandle(mutexHandle);
    CloseHandle(semaphoreHandle);
    CloseHandle(eventHandle);
    return rc == WAIT_OBJECT_0 ? 0 : 2;
}
