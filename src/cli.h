#pragma once
#include <set>
#include <string>
#include <vector>

enum class Command { Help, Trace, Inspect, Validate };

struct TraceOptions {
    std::wstring out;
    std::wstring cwd;
    std::vector<std::wstring> child;
    std::vector<std::wstring> env;
    std::wstring stdinPath, stdoutPath, stderrPath;
    std::wstring syscalls = L"all";
    std::wstring argDb;
    std::wstring captureSites = L"ntdll,win32u";
    std::wstring threads = L"all";
    std::wstring decodeLevel = L"known";
    std::wstring snapshot = L"pointer-args-and-stack";
    std::wstring minidump = L"none";
    std::wstring privacy = L"raw";
    uint64_t timeoutMs = 0, maxEvents = 0, maxBlobBytes = 1048576, stackBytes = 512;
    bool killOnTimeout = false, detachOnTimeout = false, captureHandles = false, captureModules = false, hashModules = false;
    bool suspendedStart = false, verbose = false, quiet = false, noBufferContents = false;
};

struct InspectOptions {
    std::wstring in;
    uint64_t limit = 20;
    bool json = false;
    bool verbose = false;
    bool replayReadiness = false;
    bool objects = false;
    bool paths = false;
    bool handles = false;
    bool gaps = false;
    bool blobs = false;
    uint32_t thread = 0;
    std::wstring syscalls = L"all";
};
struct ValidateOptions { std::wstring in; };

struct CliOptions {
    Command command = Command::Help;
    TraceOptions trace;
    InspectOptions inspect;
    ValidateOptions validate;
};

bool parse_cli(int argc, wchar_t** argv, CliOptions& out, std::wstring& error);
void print_usage();
