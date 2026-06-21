#include "prototypes.h"
#include "util.h"
#include <algorithm>
#include <fstream>
#include <sstream>

static ArgPrototype a(const char* name, const char* type, uint16_t dir, uint16_t dec, uint16_t kind, int32_t sz = -1, const char* sem = "") {
    return { name, type, sem, dir, dec, kind, sz };
}

PrototypeDb::PrototypeDb() {
    add({1, "NtClose", {a("Handle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE)}});
    add({2, "NtCreateFile", {a("FileHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("AllocationSize","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("FileAttributes","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ShareAccess","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("CreateDisposition","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("CreateOptions","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("EaBuffer","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("EaLength","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({3, "NtOpenFile", {a("FileHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("ShareAccess","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("OpenOptions","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({4, "NtReadFile", {a("FileHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("Event","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ApcRoutine","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("ApcContext","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("Buffer","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,6), a("Length","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ByteOffset","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("Key","PULONG",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({5, "NtWriteFile", {a("FileHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("Event","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ApcRoutine","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("ApcContext","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("Buffer","PVOID",TCWT_ARG_IN,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,6), a("Length","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ByteOffset","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("Key","PULONG",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({6, "NtQueryInformationFile", {a("FileHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("FileInformation","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,3), a("Length","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("FileInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({7, "NtSetInformationFile", {a("FileHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("IoStatusBlock","PIO_STATUS_BLOCK",TCWT_ARG_OUT,TCWT_DEC_IO_STATUS_BLOCK,TCWT_VAL_STRUCT), a("FileInformation","PVOID",TCWT_ARG_IN,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,3), a("Length","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("FileInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({8, "NtAllocateVirtualMemory", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID*",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("ZeroBits","ULONG_PTR",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("RegionSize","PSIZE_T",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("AllocationType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Protect","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({9, "NtFreeVirtualMemory", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID*",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("RegionSize","PSIZE_T",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("FreeType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({10, "NtProtectVirtualMemory", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID*",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("RegionSize","PSIZE_T",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("NewProtect","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("OldProtect","PULONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({11, "NtCreateSection", {a("SectionHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("MaximumSize","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("SectionPageProtection","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("AllocationAttributes","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("FileHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE)}});
    add({12, "NtMapViewOfSection", {a("SectionHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID*",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("ZeroBits","ULONG_PTR",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("CommitSize","SIZE_T",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("SectionOffset","PLARGE_INTEGER",TCWT_ARG_INOUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("ViewSize","PSIZE_T",TCWT_ARG_INOUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("InheritDisposition","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("AllocationType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Win32Protect","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({13, "NtUnmapViewOfSection", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({14, "NtCreateThreadEx", {a("ThreadHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("StartRoutine","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("Argument","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({15, "NtWaitForSingleObject", {a("Handle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("Alertable","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Timeout","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({16, "NtWaitForMultipleObjects", {a("Count","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Handles","PHANDLE",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("WaitType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Alertable","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Timeout","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({17, "NtDelayExecution", {a("Alertable","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("DelayInterval","PLARGE_INTEGER",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({18, "NtQuerySystemTime", {a("SystemTime","PLARGE_INTEGER",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({19, "NtQueryPerformanceCounter", {a("PerformanceCounter","PLARGE_INTEGER",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("PerformanceFrequency","PLARGE_INTEGER",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({20, "NtOpenKey", {a("KeyHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({21, "NtCreateKey", {a("KeyHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("TitleIndex","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Class","PUNICODE_STRING",TCWT_ARG_IN,TCWT_DEC_UNICODE_STRING,TCWT_VAL_UTF16_STRING), a("CreateOptions","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Disposition","PULONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({22, "NtQueryValueKey", {a("KeyHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ValueName","PUNICODE_STRING",TCWT_ARG_IN,TCWT_DEC_UNICODE_STRING,TCWT_VAL_UTF16_STRING), a("KeyValueInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("KeyValueInformation","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,4), a("Length","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ResultLength","PULONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({23, "NtSetValueKey", {a("KeyHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ValueName","PUNICODE_STRING",TCWT_ARG_IN,TCWT_DEC_UNICODE_STRING,TCWT_VAL_UTF16_STRING), a("TitleIndex","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Type","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Data","PVOID",TCWT_ARG_IN,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,5), a("DataSize","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({24, "NtCreateEvent", {a("EventHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("EventType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("InitialState","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({25, "NtOpenEvent", {a("EventHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({26, "NtSetEvent", {a("EventHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("PreviousState","PLONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({27, "NtResetEvent", {a("EventHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("PreviousState","PLONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({28, "NtQueryVirtualMemory", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("BaseAddress","PVOID",TCWT_ARG_IN,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER), a("MemoryInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("MemoryInformation","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,4), a("MemoryInformationLength","SIZE_T",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ReturnLength","PSIZE_T",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({29, "NtQueryInformationProcess", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ProcessInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ProcessInformation","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,3), a("ProcessInformationLength","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ReturnLength","PULONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({30, "NtQuerySystemInformation", {a("SystemInformationClass","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("SystemInformation","PVOID",TCWT_ARG_OUT,TCWT_DEC_BUFFER_BY_SIZE_ARG,TCWT_VAL_BUFFER,2), a("SystemInformationLength","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ReturnLength","PULONG",TCWT_ARG_OUT,TCWT_DEC_POINTER_RAW,TCWT_VAL_POINTER)}});
    add({31, "NtOpenSection", {a("SectionHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({32, "NtDuplicateObject", {a("SourceProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("SourceHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("TargetProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("TargetHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("HandleAttributes","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("Options","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({33, "NtOpenProcess", {a("ProcessHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("ClientId","PCLIENT_ID",TCWT_ARG_IN,TCWT_DEC_CLIENT_ID,TCWT_VAL_STRUCT)}});
    add({34, "NtOpenThread", {a("ThreadHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("ClientId","PCLIENT_ID",TCWT_ARG_IN,TCWT_DEC_CLIENT_ID,TCWT_VAL_STRUCT)}});
    add({35, "NtCreateMutant", {a("MutantHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("InitialOwner","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({36, "NtOpenMutant", {a("MutantHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({37, "NtCreateSemaphore", {a("SemaphoreHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("InitialCount","LONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("MaximumCount","LONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({38, "NtOpenSemaphore", {a("SemaphoreHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({39, "NtCreateTimer", {a("TimerHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("TimerType","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({40, "NtOpenTimer", {a("TimerHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({41, "NtCreateIoCompletion", {a("IoCompletionHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("Count","ULONG",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64)}});
    add({42, "NtOpenIoCompletion", {a("IoCompletionHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({43, "NtCreateDirectoryObject", {a("DirectoryHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({44, "NtOpenDirectoryObject", {a("DirectoryHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({45, "NtAlpcCreatePort", {a("PortHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("PortAttributes","PVOID",TCWT_ARG_IN,TCWT_DEC_STRUCT_BYTES,TCWT_VAL_STRUCT)}});
    add({46, "NtAlpcConnectPort", {a("PortHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("PortName","PUNICODE_STRING",TCWT_ARG_IN,TCWT_DEC_UNICODE_STRING,TCWT_VAL_UTF16_STRING), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS), a("PortAttributes","PVOID",TCWT_ARG_IN,TCWT_DEC_STRUCT_BYTES,TCWT_VAL_STRUCT)}});
    add({47, "NtOpenProcessToken", {a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("TokenHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER)}});
    add({48, "NtOpenThreadToken", {a("ThreadHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("OpenAsSelf","BOOLEAN",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("TokenHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER)}});
    add({49, "NtCreateJobObject", {a("JobHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({50, "NtOpenJobObject", {a("JobHandle","PHANDLE",TCWT_ARG_OUT,TCWT_DEC_POINTER_TO_POINTER,TCWT_VAL_POINTER), a("DesiredAccess","ACCESS_MASK",TCWT_ARG_IN,TCWT_DEC_SCALAR,TCWT_VAL_U64), a("ObjectAttributes","POBJECT_ATTRIBUTES",TCWT_ARG_IN,TCWT_DEC_OBJECT_ATTRIBUTES,TCWT_VAL_OBJECT_ATTRS)}});
    add({51, "NtAssignProcessToJobObject", {a("JobHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE), a("ProcessHandle","HANDLE",TCWT_ARG_IN,TCWT_DEC_HANDLE,TCWT_VAL_HANDLE)}});
}

void PrototypeDb::add(SyscallPrototype p) { byName_[p.name] = std::move(p); }
const SyscallPrototype* PrototypeDb::by_name(const std::string& name) const { auto it = byName_.find(name); return it == byName_.end() ? nullptr : &it->second; }
const SyscallPrototype* PrototypeDb::by_number(uint32_t number) const { auto it = numberToName_.find(number); return it == numberToName_.end() ? nullptr : by_name(it->second); }
void PrototypeDb::bind_number(uint32_t number, const std::string& name) { if (by_name(name)) numberToName_[number] = name; }

static uint16_t dir_from_text(const std::string& s) {
    if (s == "out") return TCWT_ARG_OUT;
    if (s == "inout") return TCWT_ARG_INOUT;
    return TCWT_ARG_IN;
}

static uint16_t policy_from_text(const std::string& s) {
    if (s == "ptr") return TCWT_DEC_POINTER_RAW;
    if (s == "buffer") return TCWT_DEC_BUFFER_BY_SIZE_ARG;
    if (s == "unicode") return TCWT_DEC_UNICODE_STRING;
    if (s == "object") return TCWT_DEC_OBJECT_ATTRIBUTES;
    if (s == "iosb") return TCWT_DEC_IO_STATUS_BLOCK;
    if (s == "clientid") return TCWT_DEC_CLIENT_ID;
    if (s == "handle") return TCWT_DEC_HANDLE;
    if (s == "struct") return TCWT_DEC_STRUCT_BYTES;
    if (s == "ptrptr") return TCWT_DEC_POINTER_TO_POINTER;
    return TCWT_DEC_SCALAR;
}

static uint16_t kind_for_policy(uint16_t p) {
    switch (p) {
    case TCWT_DEC_HANDLE: return TCWT_VAL_HANDLE;
    case TCWT_DEC_BUFFER_BY_SIZE_ARG: return TCWT_VAL_BUFFER;
    case TCWT_DEC_UNICODE_STRING: return TCWT_VAL_UTF16_STRING;
    case TCWT_DEC_OBJECT_ATTRIBUTES: return TCWT_VAL_OBJECT_ATTRS;
    case TCWT_DEC_IO_STATUS_BLOCK:
    case TCWT_DEC_CLIENT_ID:
    case TCWT_DEC_STRUCT_BYTES: return TCWT_VAL_STRUCT;
    case TCWT_DEC_POINTER_RAW:
    case TCWT_DEC_POINTER_TO_POINTER: return TCWT_VAL_POINTER;
    default: return TCWT_VAL_U64;
    }
}

bool PrototypeDb::load_text_file(const std::wstring& path, std::wstring& error) {
    std::ifstream in(path);
    if (!in) {
        error = L"failed to open arg-db: " + path;
        return false;
    }
    uint32_t nextId = 1000;
    for (const auto& [_, p] : byName_) if (p.id >= nextId) nextId = p.id + 1;
    std::string line;
    uint32_t lineNo = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream iss(line);
        std::string name;
        if (!(iss >> name)) continue;
        SyscallPrototype p{};
        p.id = nextId++;
        p.name = name;
        std::string tok;
        while (iss >> tok) {
            std::vector<std::string> parts;
            size_t start = 0;
            while (start <= tok.size()) {
                size_t colon = tok.find(':', start);
                if (colon == std::string::npos) colon = tok.size();
                parts.push_back(tok.substr(start, colon - start));
                start = colon + 1;
            }
            if (parts.size() < 2) {
                error = L"bad arg-db token on line " + std::to_wstring(lineNo);
                return false;
            }
            ArgPrototype ap{};
            ap.name = parts[0];
            ap.type = parts[1];
            ap.direction = parts.size() > 2 ? dir_from_text(parts[2]) : TCWT_ARG_IN;
            ap.decode_policy = parts.size() > 3 ? policy_from_text(parts[3]) : TCWT_DEC_SCALAR;
            ap.value_kind = kind_for_policy(ap.decode_policy);
            ap.size_from_arg = parts.size() > 4 && !parts[4].empty() ? std::stoi(parts[4]) : -1;
            p.args.push_back(ap);
        }
        add(std::move(p));
    }
    return true;
}

static std::string trim_copy(std::string s) {
    auto ws = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && ws(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && ws(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

static std::string json_string_value(const std::string& obj, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t p = obj.find(needle);
    if (p == std::string::npos) return "";
    p = obj.find(':', p + needle.size());
    if (p == std::string::npos) return "";
    p = obj.find('"', p + 1);
    if (p == std::string::npos) return "";
    std::string out;
    for (++p; p < obj.size(); ++p) {
        if (obj[p] == '\\' && p + 1 < obj.size()) { out.push_back(obj[++p]); continue; }
        if (obj[p] == '"') break;
        out.push_back(obj[p]);
    }
    return out;
}

static int json_int_value(const std::string& obj, const std::string& key, int def) {
    std::string needle = "\"" + key + "\"";
    size_t p = obj.find(needle);
    if (p == std::string::npos) return def;
    p = obj.find(':', p + needle.size());
    if (p == std::string::npos) return def;
    ++p;
    while (p < obj.size() && isspace(static_cast<unsigned char>(obj[p]))) ++p;
    char* end = nullptr;
    long v = strtol(obj.c_str() + p, &end, 10);
    return end == obj.c_str() + p ? def : static_cast<int>(v);
}

static std::vector<std::string> json_objects_in_array(const std::string& s, size_t arrayStart) {
    std::vector<std::string> out;
    size_t p = s.find('[', arrayStart);
    if (p == std::string::npos) return out;
    int depth = 0;
    size_t objStart = std::string::npos;
    bool inString = false;
    for (; p < s.size(); ++p) {
        char c = s[p];
        if (c == '"' && (p == 0 || s[p - 1] != '\\')) inString = !inString;
        if (inString) continue;
        if (c == '{') {
            if (depth == 0) objStart = p;
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0 && objStart != std::string::npos) out.push_back(s.substr(objStart, p - objStart + 1));
        } else if (c == ']' && depth == 0) {
            break;
        }
    }
    return out;
}

bool PrototypeDb::load_file(const std::wstring& path, std::wstring& error, std::string* format) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = L"failed to open arg-db: " + path;
        return false;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string trimmed = trim_copy(text);
    if (!trimmed.empty() && (trimmed.front() == '[' || trimmed.front() == '{')) {
        if (format) *format = "json";
        uint32_t nextId = 2000;
        for (const auto& [_, p] : byName_) if (p.id >= nextId) nextId = p.id + 1;
        std::string wrapped = trimmed.front() == '{' ? "[" + trimmed + "]" : trimmed;
        for (const auto& obj : json_objects_in_array(wrapped, 0)) {
            std::string name = json_string_value(obj, "name");
            if (name.empty()) continue;
            SyscallPrototype proto{};
            proto.id = static_cast<uint32_t>(json_int_value(obj, "id", static_cast<int>(nextId++)));
            proto.name = name;
            size_t argsKey = obj.find("\"args\"");
            if (argsKey != std::string::npos) {
                for (const auto& argObj : json_objects_in_array(obj, argsKey)) {
                    ArgPrototype ap{};
                    ap.name = json_string_value(argObj, "name");
                    ap.type = json_string_value(argObj, "type");
                    if (ap.name.empty()) ap.name = "arg" + std::to_string(proto.args.size());
                    if (ap.type.empty()) ap.type = "uint64";
                    ap.direction = dir_from_text(json_string_value(argObj, "dir"));
                    ap.decode_policy = policy_from_text(json_string_value(argObj, "policy"));
                    ap.value_kind = kind_for_policy(ap.decode_policy);
                    ap.size_from_arg = json_int_value(argObj, "size_from", -1);
                    ap.semantic = json_string_value(argObj, "semantic");
                    proto.args.push_back(ap);
                }
            }
            add(std::move(proto));
        }
        return true;
    }
    if (format) *format = "text";
    return load_text_file(path, error);
}
