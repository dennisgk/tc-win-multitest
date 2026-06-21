#include "cli.h"
#include "util.h"
#include <iostream>

static bool need(int& i, int argc, wchar_t** argv, std::wstring& v, std::wstring& err) {
    if (i + 1 >= argc) { err = L"missing value for " + std::wstring(argv[i]); return false; }
    v = argv[++i];
    return true;
}

bool parse_cli(int argc, wchar_t** argv, CliOptions& out, std::wstring& error) {
    if (argc < 2) return true;
    std::wstring cmd = argv[1];
    if (cmd == L"trace") {
        out.command = Command::Trace;
        int i = 2;
        for (; i < argc; ++i) {
            std::wstring a = argv[i];
            if (a == L"--") { ++i; break; }
            std::wstring v;
            if (a == L"--out" && need(i, argc, argv, v, error)) out.trace.out = v;
            else if (a == L"--syscalls" && need(i, argc, argv, v, error)) out.trace.syscalls = v;
            else if (a == L"--max-syscall" && need(i, argc, argv, v, error)) out.trace.syscalls = L"0-" + v;
            else if (a == L"--capture-sites" && need(i, argc, argv, v, error)) out.trace.captureSites = v;
            else if (a == L"--threads" && need(i, argc, argv, v, error)) out.trace.threads = v;
            else if (a == L"--timeout-sec" && need(i, argc, argv, v, error)) out.trace.timeoutMs = parse_u64(v) * 1000;
            else if (a == L"--timeout-ms" && need(i, argc, argv, v, error)) out.trace.timeoutMs = parse_u64(v);
            else if (a == L"--max-events" && need(i, argc, argv, v, error)) out.trace.maxEvents = parse_u64(v);
            else if (a == L"--decode-level" && need(i, argc, argv, v, error)) out.trace.decodeLevel = v;
            else if (a == L"--arg-db" && need(i, argc, argv, v, error)) out.trace.argDb = v;
            else if (a == L"--snapshot" && need(i, argc, argv, v, error)) out.trace.snapshot = v;
            else if (a == L"--max-blob-bytes" && need(i, argc, argv, v, error)) out.trace.maxBlobBytes = parse_u64(v);
            else if (a == L"--stack-bytes" && need(i, argc, argv, v, error)) out.trace.stackBytes = parse_u64(v);
            else if (a == L"--minidump" && need(i, argc, argv, v, error)) out.trace.minidump = v;
            else if (a == L"--privacy" && need(i, argc, argv, v, error)) out.trace.privacy = v;
            else if (a == L"--cwd" && need(i, argc, argv, v, error)) out.trace.cwd = v;
            else if (a == L"--env" && need(i, argc, argv, v, error)) out.trace.env.push_back(v);
            else if (a == L"--stdin" && need(i, argc, argv, v, error)) out.trace.stdinPath = v;
            else if (a == L"--stdout" && need(i, argc, argv, v, error)) out.trace.stdoutPath = v;
            else if (a == L"--stderr" && need(i, argc, argv, v, error)) out.trace.stderrPath = v;
            else if (a == L"--kill-on-timeout") out.trace.killOnTimeout = true;
            else if (a == L"--detach-on-timeout") out.trace.detachOnTimeout = true;
            else if (a == L"--capture-handles") out.trace.captureHandles = true;
            else if (a == L"--capture-modules") out.trace.captureModules = true;
            else if (a == L"--hash-modules") out.trace.hashModules = true;
            else if (a == L"--suspended-start") out.trace.suspendedStart = true;
            else if (a == L"--verbose") out.trace.verbose = true;
            else if (a == L"--quiet") out.trace.quiet = true;
            else if (a == L"--no-buffer-contents") out.trace.noBufferContents = true;
            else if (a == L"--log" && need(i, argc, argv, v, error)) { /* accepted */ }
            else { error = L"unknown trace option: " + a; return false; }
            if (!error.empty()) return false;
        }
        for (; i < argc; ++i) out.trace.child.push_back(argv[i]);
        if (out.trace.out.empty()) { error = L"trace requires --out <path>"; return false; }
        if (out.trace.child.empty()) { error = L"trace requires -- <child.exe> [args...]"; return false; }
        return true;
    }
    if (cmd == L"inspect") {
        out.command = Command::Inspect;
        for (int i = 2; i < argc; ++i) {
            std::wstring a = argv[i], v;
            if (a == L"--in" && need(i, argc, argv, v, error)) out.inspect.in = v;
            else if (a == L"--limit" && need(i, argc, argv, v, error)) out.inspect.limit = parse_u64(v);
            else if (a == L"--syscalls" && need(i, argc, argv, v, error)) out.inspect.syscalls = v;
            else if (a == L"--thread" && need(i, argc, argv, v, error)) out.inspect.thread = static_cast<uint32_t>(parse_u64(v));
            else if (a == L"--json") out.inspect.json = true;
            else if (a == L"--verbose") out.inspect.verbose = true;
            else if (a == L"--replay-readiness") out.inspect.replayReadiness = true;
            else if (a == L"--objects") out.inspect.objects = true;
            else if (a == L"--paths") out.inspect.paths = true;
            else if (a == L"--handles") out.inspect.handles = true;
            else if (a == L"--gaps") out.inspect.gaps = true;
            else if (a == L"--blobs") out.inspect.blobs = true;
            else { error = L"unknown inspect option: " + a; return false; }
        }
        if (out.inspect.in.empty()) { error = L"inspect requires --in <path>"; return false; }
        return true;
    }
    if (cmd == L"validate") {
        out.command = Command::Validate;
        for (int i = 2; i < argc; ++i) {
            std::wstring a = argv[i], v;
            if (a == L"--in" && need(i, argc, argv, v, error)) out.validate.in = v;
            else { error = L"unknown validate option: " + a; return false; }
        }
        if (out.validate.in.empty()) { error = L"validate requires --in <path>"; return false; }
        return true;
    }
    error = L"unknown command: " + cmd;
    return false;
}

void print_usage() {
    std::wcout << L"tc-win-multitest trace --out trace.tcwtrace [options] -- <child.exe> [args...]\n"
               << L"tc-win-multitest inspect --in trace.tcwtrace [--limit n] [--syscalls spec] [--thread tid] [--json] [--verbose] [--replay-readiness] [--objects] [--paths] [--handles] [--gaps] [--blobs]\n"
               << L"tc-win-multitest validate --in trace.tcwtrace\n";
}
