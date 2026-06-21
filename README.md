# tc-win-multitest

`tc-win-multitest.exe` is a Windows x64 user-mode syscall tracing tool. It launches one child process as a debuggee, discovers `ntdll.dll` and `win32u.dll` syscall stubs, patches selected `syscall` instructions with software `INT3` breakpoints, captures entry and return register state, snapshots stack and pointer arguments when possible, and writes an append-only `.tcwtrace` file.

It does not install a kernel driver, attach to arbitrary PIDs, inject into unrelated processes, or attempt stealth, evasion, credential dumping, persistence, or protected-process bypass behavior.

## Build

Open a Visual Studio Developer Command Prompt and run:

```bat
build.bat
```

The main command used by the script is:

```bat
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tc-win-multitest.exe src\*.cpp /link /DEBUG Dbghelp.lib
```

Clean generated files with:

```bat
clean.bat
```

## Examples

```bat
tc-win-multitest trace --out fileio.tcwtrace --syscalls NtCreateFile,NtWriteFile,NtReadFile,NtClose --capture-handles -- tests\test_file_io.exe
tc-win-multitest validate --in fileio.tcwtrace
tc-win-multitest inspect --in fileio.tcwtrace --limit 20
tc-win-multitest inspect --in fileio.tcwtrace --replay-readiness
tc-win-multitest inspect --in fileio.tcwtrace --objects --paths --handles --blobs --gaps
tc-win-multitest inspect --in fileio.tcwtrace --json
```

## Trace Options

`trace` requires `--out <path>` and `-- <child.exe> [args...]`.

Supported options include `--syscalls`, `--max-syscall`, `--capture-sites`, `--threads`, `--timeout-sec`, `--timeout-ms`, `--kill-on-timeout`, `--detach-on-timeout`, `--max-events`, `--decode-level`, `--arg-db`, `--snapshot`, `--max-blob-bytes`, `--stack-bytes`, `--capture-handles`, `--capture-modules`, `--hash-modules`, `--minidump`, `--privacy`, `--no-buffer-contents`, `--cwd`, `--env`, `--stdin`, `--stdout`, `--stderr`, `--suspended-start`, `--verbose`, `--quiet`, and `--log`. `--privacy` and `--no-buffer-contents` are accepted for command-line compatibility, but this secure-context format writes raw strings and raw blob bytes because replay needs exact state.

The core implemented path is single-root-process debugging, `ntdll`/`win32u` export stub discovery, direct executable-memory syscall scanning, selected syscall breakpoint capture, raw context storage, pointer/stack blob capture, full-start/full-exit memory snapshots, basic handle open/close modeling, minidump embedding, validation, and inspection.

`--arg-db` accepts a simple text prototype database. Each non-comment line has this shape:

```text
NtName arg:type:dir:policy:size_from ...
```

Example:

```text
NtExample Buffer:PVOID:out:buffer:1 Length:ULONG:in:scalar
```

Supported policy words include `scalar`, `ptr`, `buffer`, `unicode`, `object`, `iosb`, `clientid`, `handle`, `struct`, and `ptrptr`.

## TCWT Format

The file starts with `TCWT_FILE_HEADER` and then an append-only stream of `TREC` records. Records have fixed-size envelopes with type, flags, sequence id, QPC timestamp, payload size, and CRC fields. Payloads are padded to 8-byte alignment. The implementation uses a clearly named CRC32 fallback rather than hardware CRC32C.

Important record types include trace begin/end, process/thread/module events, memory blobs, decoded values, syscall sites, syscall prototypes, syscall complete/unfinished records, handle observed/closed records, object/path/access semantic records, replay effect records, model-required/readiness records, exceptions, warnings, and errors.

The semantic observation layer is intended for replay and compatibility-layer development:

- `OBJECT_OBSERVED` records describe duplicated debuggee handles when user-mode `NtQueryObject` can resolve their type or kernel name.
- `PATH_OBSERVED` records preserve NT paths read from debuggee `OBJECT_ATTRIBUTES` and `UNICODE_STRING` structures.
- `SEMANTIC_GAP` records mark syscalls where raw trace data exists but a Linux implementation still needs an external semantic model.
- `REPLAY_*` records summarize return values, handle maps, and memory/file/registry/wait effects for deterministic replay consumers.
- `MODEL_REQUIRED` and `REPLAY_READINESS` records classify unsupported semantics by subsystem. Use `inspect --replay-readiness` to print these summaries.

Readers can scan records even if the trace was not finalized, stopping at the first invalid record envelope or checksum. `validate` also checks common cross-record references, including string ids, blob ids, syscall site/prototype references, and path/object semantic ids where v1 records are expected to be resolved.

## Privacy

Trace files contain sensitive data: raw memory buffers, paths, command lines, handle names, stack contents, module paths, and decoded argument data. This branch assumes capture and analysis happen in a secure context and records exact values instead of hashing or redacting them.

## Tests

`build.bat` builds small test programs under `tests\` for file I/O, memory, threads, concurrent syscalls, registry values, section map/unmap, synchronization objects, relative `OBJECT_ATTRIBUTES`, direct syscalls in executable memory, minidump-on-exception, and raw blob/path tracing. These are intended as focused tracer workloads, not a full Windows syscall compatibility suite.

## Limitations

This is a v1 user-mode debugger tracer. It focuses on one launched child process and does not follow child processes. Decoding is intentionally conservative; raw registers, stack windows, object/path observations, and memory blobs remain authoritative. Minidump `start` capture may be deferred until after the first stable debug event or first syscall if the loader is too early for `MiniDumpWriteDump`.

Linux reconstruction from this format can support deterministic replay of captured runs when the trace contains the observed syscall order, return values, output buffers, handle lifecycle, and memory snapshots. General Windows syscall reimplementation on Linux still requires separate semantic syscall models for NT objects, handles, path translation, sections, synchronization, registry objects, and related behavior.
