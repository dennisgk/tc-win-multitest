# ADDME: Stepwise Work Plan

Goal: make TCWT traces increasingly useful for deterministic replay and for building a Linux-side Windows syscall compatibility layer.

## 1. Strengthen TCWT Semantic Records

Status: implemented in the current pass. Added versioned semantic records, object relations, path translations, access decisions, and format documentation.

1. Add fixed binary payload docs for `OBJECT_OBSERVED`, `PATH_OBSERVED`, and `SEMANTIC_GAP` to `meta/FORMAT.md`.
2. Add record version/flags fields to semantic records so future readers can handle extensions.
3. Add `OBJECT_RELATION` records for relationships such as section-from-file, view-from-section, thread-in-process, key-under-key, and handle-duplicate-of.
4. Add `PATH_TRANSLATION` records for NT path, DOS path, volume path, device path, and normalized replay path.
5. Add `ACCESS_DECISION` records that preserve desired access, granted access, share access, create disposition, create options, attributes, and status.

## 2. Improve Object and Handle Modeling

Status: implemented in the current pass for user-mode observable handles. The tracer now tracks generic output handle arguments, duplicate/root/lifecycle relations, pseudo handles, object ids for unresolved closes, and process-exit cleanup.

1. Track every successful handle-producing syscall, not only the current file/key/event/section/thread subset.
2. Track handle duplication and inheritance.
3. Track pseudo handles separately from real process handles.
4. Query and store handle type/name after open/create/map/duplicate operations when safe.
5. Preserve root-directory handle context for relative `OBJECT_ATTRIBUTES` paths.
6. Emit object lifecycle records for create, open, reference, map, unmap, duplicate, close, and process-exit cleanup.
7. Add object ids for unresolved handles instead of leaving `object_id = 0`.

## 3. Expand Prototype Coverage

Status: implemented in the current pass for common v1 coverage. Added registry, section/view, synchronization, process/thread/token/job, ALPC, IO completion, timer, mutant, semaphore, and directory object prototypes. Added JSON arg-db support and arg-db source/hash trace records.

1. Add built-in prototypes for common registry syscalls.
2. Add built-in prototypes for section and view syscalls.
3. Add built-in prototypes for synchronization syscalls.
4. Add built-in prototypes for process/thread/token/job syscalls.
5. Add built-in prototypes for ALPC, IO completion, timers, mutants, semaphores, and directory objects.
6. Add version/build metadata for prototype tables.
7. Support external JSON arg-db in addition to the current simple text arg-db.
8. Record arg-db source and hash in the trace.

## 4. Deep Decode Common Structures

Status: implemented in the current pass for v1 TLV coverage. The tracer now emits `DECODED_VALUE` records for `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `CLIENT_ID`, and selected memory/info structures, with binary TLVs and decoded blob refs attached to syscall arguments.

1. Decode `UNICODE_STRING` into structured fields plus string blob.
2. Decode `OBJECT_ATTRIBUTES` including root handle, object name, attributes, security descriptor pointer, and SQOS pointer.
3. Decode `IO_STATUS_BLOCK`.
4. Decode `CLIENT_ID`.
5. Decode `MEMORY_BASIC_INFORMATION`.
6. Decode key-value information classes.
7. Decode file information classes.
8. Decode section/view size, offset, protection, allocation attributes, and inherit disposition.
9. Store decoded values as binary TLV instead of JSON or raw-only blobs.

## 5. Improve Pointer and Buffer Capture

Status: implemented in the current pass for v1 capture quality. Pointer blobs now include reason/source metadata, identical blobs are deduplicated by SHA-256/source/request/status, read failures distinguish no-access/partial-copy cases where observable, and output buffer sizing uses `IO_STATUS_BLOCK.Information` when available.

1. Use prototype direction to capture only meaningful before/after buffers.
2. Capture output buffers after syscall using actual returned lengths when available.
3. For `IO_STATUS_BLOCK`, use the Information field to size read/write outputs.
4. Add per-blob reason/source metadata.
5. Deduplicate identical blobs by SHA-256.
6. Add optional compression for large blobs.
7. Add read-failure records that distinguish invalid pointer, guarded page, partial copy, and access denied.

## 6. Improve Syscall Site Discovery

Status: implemented in the current pass for v1 discovery robustness. The tracer now deduplicates module load records by base, records breakpoint install/restore/reinstall state transitions, supports direct-site confidence metadata, and rescans executable direct-syscall regions after `NtProtectVirtualMemory`.

1. Avoid repeated module enumeration records for the same module base.
2. Track executable memory mappings created after startup and scan them when `--capture-sites direct` is enabled.
3. Re-scan after `NtProtectVirtualMemory` changes a region to executable.
4. Add confidence fields and validation metadata for direct syscall sites.
5. Add support for hotpatch and alternate modern syscall stub variants.
6. Record original bytes and patch state transitions.

## 7. Improve Breakpoint Correctness

1. Suspend sibling threads around breakpoint restore/reinstall when needed.
2. Handle two threads racing on the same syscall site.
3. Track temporary unpatched sites during single-step.
4. Restore all breakpoints before detach or abnormal tracer exit.
5. Emit unfinished syscall records for all pending threads on timeout, detach, or process exit.
6. Add stress tests with many threads calling syscalls concurrently.

Status: implemented for v1 robustness. Breakpoint patch writes are wrapped with best-effort sibling-thread suspension, patch state transitions are recorded, all breakpoints are restored on timeout/max-event/process-exit paths, unfinished pending syscalls are emitted before abort/detach paths, and `tests/test_concurrent_syscalls.cpp` exercises multi-threaded event/wait/close syscall tracing. Sibling threads are not held suspended across the syscall itself because blocking waits or file I/O can deadlock the debuggee.

## 8. Add Replay-Oriented Records

1. Add `REPLAY_SYSCALL_RESULT` records with canonical replay status, return value, errno-like mapping, and output blob refs.
2. Add `REPLAY_HANDLE_MAP` records mapping Windows handle values to trace object ids.
3. Add `REPLAY_MEMORY_EFFECT` records for allocation, free, protect, map, unmap, and copy effects.
4. Add `REPLAY_FILE_EFFECT` records for create/open/read/write/set-info/query-info.
5. Add `REPLAY_REGISTRY_EFFECT` records for open/query/set/enumerate/delete.
6. Add `REPLAY_WAIT_EFFECT` records for wait result, timeout behavior, alertability, and signaled object.

Status: implemented in the current pass. The writer emits replay syscall results, handle maps, memory/file/registry/wait effect records, canonical status strings, output blob ids, and object ids where available.

## 9. Linux Compatibility Model Metadata

1. Add a model-required table listing syscalls observed but not semantically implemented.
2. For each semantic gap, include required object model, path model, memory model, security model, or scheduler model.
3. Group semantic gaps by subsystem: file, registry, memory, process, thread, sync, time, ALPC, GUI/win32k, security.
4. Add reader output that summarizes replay readiness by syscall and subsystem.
5. Add `inspect --replay-readiness`.

Status: implemented in the current pass. Semantic gaps now emit `MODEL_REQUIRED`, gaps are classified into replay subsystems, trace-end `REPLAY_READINESS` summarizes support/gaps, and `inspect --replay-readiness` prints model requirements plus subsystem readiness.

## 10. Improve Inspect and Validate

1. Teach `inspect` to print object graph summaries.
2. Teach `inspect` to print path translation summaries.
3. Teach `inspect` to print semantic gaps grouped by syscall.
4. Add `inspect --objects`, `--paths`, `--handles`, `--gaps`, and `--blobs`.
5. Add validation checks for referenced string ids and blob ids.
6. Add validation checks for syscall records referencing known sites/prototypes.
7. Add validation checks for handle lifecycle consistency.
8. Add validation checks for object ids and path ids.

Status: implemented in the current pass. `inspect` now supports `--objects`, `--paths`, `--handles`, `--gaps`, and `--blobs`, prints graph/path/gap/blob summaries, and `validate` performs cross-record checks for string ids, blob ids, syscall site/prototype references, path translations, and resolved semantic ids while allowing explicitly unresolved v1 handle cleanup records.

## 11. Privacy and Redaction

1. Make `--privacy hash` hash paths, command lines, environment values, object names, and user/machine identifiers.
2. Keep stable salted hashes so equal values can be correlated within one trace.
3. Ensure `--privacy redact` redacts object names and paths in every semantic record.
4. Add optional `--no-buffer-contents` for traces that should retain metadata but not raw memory contents.
5. Add warnings when raw memory blobs are stored under privacy modes that may still expose sensitive data.

Status: implemented in the current pass. Default `--privacy hash` now stores per-trace salted hashes for command lines, cwd, module paths, object names, NT/path translations, registry values, and arg-db paths. `--privacy redact` keeps placeholders. `--no-buffer-contents` writes blob metadata and SHA-256 hashes while omitting raw blob bytes, and the tracer warns when non-raw privacy modes still store blob contents.

## 12. Tests

1. Add tests for registry open/query/set.
2. Add tests for section create/map/unmap.
3. Add tests for events, semaphores, mutants, timers, and waits.
4. Add tests for thread creation, thread exit, and waits.
5. Add tests for relative `OBJECT_ATTRIBUTES` root-directory paths.
6. Add tests for direct syscalls in executable memory.
7. Add tests for concurrent syscall tracing.
8. Add tests for minidump start/exit/exception policies.
9. Add tests for `--privacy hash` and `--privacy redact`.
10. Add tests that validate semantic record counts and object lifecycle consistency.

Status: implemented in the current pass for focused v1 workloads. Added tests for registry query/set, section create/map/unmap, events/semaphores/mutants/timers/waits, relative `OBJECT_ATTRIBUTES`, direct syscall executable memory, minidump exception capture, privacy/no-buffer tracing, and concurrent syscall tracing. Validation and inspect summary commands cover semantic counts and lifecycle summaries.

## 13. Documentation

1. Update `README.md` whenever a record type or CLI option changes.
2. Keep `meta/FORMAT.md` as the authoritative binary layout reference.
3. Add example trace snippets for file, registry, memory, and synchronization workloads.
4. Document what deterministic replay can do.
5. Document what semantic reimplementation still requires outside the trace.

Status: implemented in the current pass. `README.md` documents the new CLI options and tests, `meta/FORMAT.md` remains the binary layout reference, and `meta/README.md` now explains the program architecture and replay boundary in general terms.
