#pragma once
#include "memory_reader.h"
#include "prototypes.h"
#include "tcwt_writer.h"
#include <windows.h>

struct CapturedArg {
    TCWT_ARG_CAPTURE rec{};
    ArgPrototype proto{};
};

struct EntryCapture {
    TCWT_CONTEXT_X64 before{};
    uint64_t args[16]{};
    std::vector<CapturedArg> captures;
    TCWT_BLOB_REF stackBefore{};
    TCWT_BLOB_REF stackAfter{};
    uint64_t qpcEnter = 0;
    uint64_t ftEnter = 0;
    uint64_t returnAddress = 0;
    uint64_t callId = 0;
};

TCWT_CONTEXT_X64 context_from_win(const CONTEXT& c);
uint64_t arg_value_from_context_or_stack(const CONTEXT& c, const MemoryReader& mr, size_t index);
EntryCapture capture_entry(TcwtWriter& writer, const MemoryReader& mr, const CONTEXT& c, const SyscallPrototype* proto, uint64_t stackBytes, uint64_t maxBlobBytes, uint64_t callId = 0);
void capture_exit(TcwtWriter& writer, const MemoryReader& mr, const CONTEXT& c, const SyscallPrototype* proto, EntryCapture& entry, uint64_t stackBytes, uint64_t maxBlobBytes);
