# tc-win-multitest Architecture

`tc-win-multitest.exe` is a user-mode Windows syscall tracer for one child process launched by the tool. It uses the Windows debugging API, not a kernel driver. It does not attach to arbitrary PIDs and does not inject into unrelated processes.

## Capture Flow

1. `trace` parses options, opens a TCWT file, writes trace/prototype metadata, and launches the child with `CreateProcessW` plus `DEBUG_ONLY_THIS_PROCESS`.
2. The debugger loop consumes `WaitForDebugEvent` events for process, thread, module, exception, and exit notifications.
3. When `ntdll.dll` or `win32u.dll` loads, the tracer reads the child module image, finds exported `Nt*`/`Zw*` syscall stubs, and records each `0F 05` syscall instruction as a `SYSCALL_SITE`.
4. If `--capture-sites direct` is enabled, executable memory is scanned for likely raw `syscall` instructions.
5. Each selected syscall site is patched with an `INT3` software breakpoint. Breakpoint install, restore, reinstall, and final restore operations are recorded.
6. On breakpoint hit, the tracer restores the original byte, rewinds `RIP`, reads full x64 context, decodes syscall number and arguments, captures stack and pointer inputs, enables single-step, and continues the child.
7. On the single-step event after the syscall, it reads return context, captures output/inout pointer buffers, writes `SYSCALL_COMPLETE`, and emits semantic/replay companion records where possible.
8. On exit, timeout, or max-event stop, pending calls are marked unfinished and all breakpoints are restored before the trace is finalized.

## Decoding Model

The tracer always stores raw register context and raw argument slots. A built-in prototype database adds names and pointer-decoding rules for common NT syscalls. Optional arg-db files can extend this. Decoders currently handle scalar values, handles, raw pointers, buffer pointers with size arguments, `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `CLIENT_ID`, pointer-to-pointer values, and selected memory information structures.

Raw blobs remain the authoritative evidence. Decoded records are convenience views for inspection and replay tooling.

## Semantic And Replay Records

TCWT contains several layers:

- Raw execution records: process/thread/module events, syscall sites, complete/unfinished syscalls, contexts, and blobs.
- Semantic observations: handles, objects, paths, access decisions, object relations, and semantic gaps.
- Replay summaries: syscall results, handle maps, memory/file/registry/wait effects, model-required records, and subsystem readiness records.

These replay records help a Linux-side runner deterministically replay a captured execution by returning the same syscall results and output buffers. They do not magically implement Windows on Linux. A general compatibility layer still needs semantic models for NT object namespaces, handles, file sharing, paths, registry hives, sections, synchronization, scheduling, security, GUI/win32k, and time.

## Secure-Context Raw Capture

The current format assumes capture and analysis happen in a secure context. Paths, command lines, module paths, object names, registry value names, stack bytes, and pointer-buffer bytes are recorded raw so a runtime can reseed exact Windows state.

Legacy `--privacy`, `--no-buffer-contents`, and `--hash-modules` switches are accepted for command-line compatibility, but the tracer preserves raw values and raw blobs because `tc-winrun` needs exact bytes.

## Inspect And Validate

`inspect` prints syscall summaries by default. Additional views include:

```bat
tc-win-multitest inspect --in trace.tcwtrace --objects
tc-win-multitest inspect --in trace.tcwtrace --paths
tc-win-multitest inspect --in trace.tcwtrace --handles
tc-win-multitest inspect --in trace.tcwtrace --gaps
tc-win-multitest inspect --in trace.tcwtrace --blobs
tc-win-multitest inspect --in trace.tcwtrace --replay-readiness
```

`validate` scans the append-only stream, verifies record envelopes and CRCs, and checks common references such as string ids, blob ids, syscall sites, prototypes, and path/object semantic ids.
