#include <windows.h>

int wmain() {
    RaiseException(0x42424242, 0, 0, nullptr);
    return 0;
}
