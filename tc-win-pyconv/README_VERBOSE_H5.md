# TCWT H5 Verbose Reference

This document describes the HDF5 files produced by `tc-win-pyconv`. These files are an analysis-friendly projection of one or more `.tcwtrace` binary traces emitted by `tc-win-multitest.exe`.

The `.tcwtrace` file remains the authoritative raw trace. The H5 file preserves the important ordering, identifiers, decoded fields, and raw blob bytes in a form that is easier to consume from Python, notebooks, model-training code, and replay-tool development.

Traces are captured in a secure-context mode. Paths, object names, stack bytes, pointee buffers, decoded values, and blob bytes are stored as raw values. The converter does not hash or redact values.

## Top-Level Layout

Every converted H5 file has this shape:

```text
/
  attrs:
    schema
    source_count
  record_type_dictionary/
  runs/
    run_000/
    run_001/
    ...
```

`/record_type_dictionary` maps numeric TCWT record type ids to names such as `SYSCALL_COMPLETE`, `MEMORY_BLOB`, `MODULE_SNAPSHOT`, and `REPLAY_FILE_EFFECT`.

`/runs` contains one group per source trace. A normal single-trace conversion has `run_000`. A batch conversion has one run group per repetition.

## Post-Barrier Diagnostics Overview

The current H5 schema includes the full post-barrier diagnostic set from `meta/ADDITIONAL_POST_BARRIER.md`. These tables are intended to explain why a traced process selected one helper/syscall path rather than another. They are analysis records, not replay records, and live directly under each `/runs/run_###` group.

Control-flow decision tables:

- `/decision_call_stacks`: syscall entry/exit stack-frame rows with `call_stack_id`.
- `/decision_branches`: final decoded conditional branches before a syscall boundary.
- `/decision_rip_windows`: compact pre-entry and post-exit RIP windows.
- `/helper_chains`: helper/caller chain frames leading to syscall boundaries.
- `/decision_hotspots`: compact summaries for branch/helper/heap/object/write evidence.

Heap, object, handle, loader, and write-provenance tables:

- `/heap_snapshots`: structured `ProcessHeap + 0x0..0x800` qword snapshots.
- `/heap_field_events`: tracked heap-field changes with writer RIP.
- `/heap_write_events`: heap writes with before/after blob ids.
- `/object_instances`: handle-backed object observations.
- `/object_field_events`: object field mutations when ownership can be associated.
- `/handle_state`: per-boundary logical handle/object state.
- `/handle_events`: create/open/close lifecycle events.
- `/loader_state`: per-boundary loaded module state.
- `/loader_write_events`: PEB, TEB, ntdll/global, and module-image writes.
- `/recognized_structures`: stable ids for recognized PEB/TEB/heap/object structures.
- `/write_provenance`: unified write provenance across heap and loader/private writes.

Helper context, pointer semantics, and focused barrier views:

- `/helper_alloc_context`: helper/syscall arguments and captured pointee blob ids.
- `/pointer_semantics`: followed pointer metadata with source, classification, region, and blob id.
- `/barrier_focus_links`: flat cross-reference rows for focused barriers.
- `/barrier_focus/easygui_67_68/*`: filtered views for helper chains, object reads, heap transitions, and focused blobs around boundaries 67 and 68.

Important implementation notes:

- Call stacks and helper chains are conservative user-stack scans from captured x64 contexts, not full Windows unwind metadata.
- Branch rows currently cover common x64 conditional branches observed in the between-syscall trap-flag stream.
- Object field events require a write to be associated with a known object; some traces legitimately leave this table empty.
- Blob-backed rows use `/blob_bytes/<blob_id>` for the raw bytes.

## Table Representation

Most H5 tables are represented as groups where each column is a dataset:

```text
/runs/run_000/syscalls/
  call_id
  pid
  tid
  syscall_number
  syscall_name
  ...
```

Each table group has a `row_count` attribute. Column datasets in the same table have the same length. String columns use UTF-8 HDF5 string datasets. Numeric columns are stored as unsigned 64-bit integers unless the converter explicitly emits another type.

To read a table in Python:

```python
import h5py

with h5py.File("easygui_10_10000_updated.h5", "r") as h:
    run = h["runs"]["run_000"]
    syscalls = run["syscalls"]
    names = syscalls["syscall_name"][:]
    call_ids = syscalls["call_id"][:]
```

## Run Group Attributes

Each `/runs/run_###` group has:

- `source_path`: absolute path to the `.tcwtrace` file that produced this run.
- `schema`: H5 schema label, currently `tcwtrace-h5-v1`.
- `record_count`: number of TCWT record envelopes converted.
- `syscall_count`: number of `SYSCALL_COMPLETE` rows.
- `blob_count`: number of `MEMORY_BLOB` rows.

For batch outputs, compare these attributes across runs to see how much each repetition captured before timeout or exit.

## `/header`

`/runs/run_###/header` stores TCWT file header fields as HDF5 attributes:

- `magic`: TCWT magic value.
- `major_version`, `minor_version`: TCWT format version.
- `header_size`: binary header size.
- `pointer_size`: pointer width, normally `8`.
- `endian`: endian marker, little-endian for Windows x64.
- `arch`: architecture marker.
- `flags`: TCWT file flags.
- `created_filetime_utc`: trace creation time as Windows FILETIME.
- `qpc_frequency`: QueryPerformanceCounter frequency used for QPC timestamps.
- `record_stream_offset`: byte offset where records begin in the raw file.
- `footer_offset`: footer/finalization offset if finalized.
- `trace_uuid`: trace identifier bytes rendered as hex.

Use `qpc_frequency` with `qpc_enter`, `qpc_exit`, and record `qpc_timestamp` values to convert QPC deltas to seconds.

## `/records`

`/records` has one row per TCWT record envelope, regardless of whether the converter parses that payload into a specialized table.

Columns:

- `offset`: byte offset of the record in the `.tcwtrace` file.
- `type`: numeric TCWT record type.
- `type_name`: record type label.
- `flags`: record envelope flags.
- `header_size`: binary record header size.
- `payload_size`: payload size after 8-byte alignment.
- `sequence_id`: monotonic record sequence id from the writer.
- `qpc_timestamp`: writer-side QPC timestamp when the record was emitted.
- `payload_crc32c`: payload CRC/checksum field.
- `header_crc32c`: header CRC/checksum field.

This table is the best place to reconstruct raw event order. Specialized tables are easier to query, but `/records.sequence_id` and `/records.offset` preserve the original stream order.

## `/strings`

TCWT stores strings in a string table and many records refer to string ids. The H5 converter resolves most `*_sid` fields into companion string columns, but `/strings` keeps the original mapping.

Columns:

- `id`: string id.
- `text`: UTF-8 string value.

Use this table when a specialized row only has a `*_sid` column or when debugging raw TCWT payloads.

## `/modules`

`/modules` contains module load and unload records.

Columns:

- `record_type`: `MODULE_LOAD` or `MODULE_UNLOAD`.
- `module_id`: trace-local module id.
- `base`: module base address in the debuggee.
- `size`: image size if known.
- `flags`: module flags. Current bits include ntdll/win32u markers.
- `path_sid`: string id for the path.
- `path`: resolved module path.

This table is event-based. For a time-aware module set at a syscall boundary, use `/module_snapshots` and `/module_snapshot_entries`.

## `/syscalls`

`/syscalls` contains one row per completed syscall.

Core identity columns:

- `call_id`: unique syscall call id within the run.
- `pid`: traced process id.
- `tid`: thread id that executed the syscall.
- `thread_seq`: trace-local thread sequence.
- `global_syscall_seq`: monotonic syscall sequence across the process.
- `per_thread_syscall_seq`: monotonic syscall sequence for this thread.
- `site_id`: breakpoint/syscall-site id.

Syscall classification columns:

- `arch`: architecture marker.
- `namespace`: syscall namespace. This distinguishes ntdll/NT syscalls from win32u GUI/GDI syscalls where known.
- `status_kind`: status interpretation category.
- `flags`: syscall flags.
- `syscall_number`: raw syscall number.
- `syscall_name_sid`: string id for the syscall name.
- `syscall_name`: resolved name, if known.
- `prototype_id`: prototype id from the built-in or external prototype database.
- `arg_count`: number of argument rows emitted in `/args`.

Timing columns:

- `qpc_enter`: QPC timestamp at syscall entry.
- `qpc_exit`: QPC timestamp after the syscall single-step completes.
- `filetime_enter_utc`: Windows FILETIME at entry.
- `filetime_exit_utc`: Windows FILETIME at exit.

Execution-state columns:

- `rip_enter`: RIP at syscall entry.
- `rsp_enter`: RSP at syscall entry.
- `return_address`: return address read from the user stack at entry.
- `raw_rax_return`: raw return value from RAX after the syscall.
- `interpreted_status`: interpreted NTSTATUS-style value when applicable.
- `stack_before_blob`: blob id for the stack snapshot at entry.
- `stack_after_blob`: blob id for the stack snapshot after return.

Join `/syscalls.call_id` to:

- `/args.call_id`
- `/syscall_module_context.call_id`
- `/memory_writes.call_id`
- `/handle_snapshots.call_id`
- `/module_snapshots.call_id`
- `/process_state.call_id`
- `/replay/* .call_id`

## `/contexts`

`/contexts` stores full general-purpose x64 register snapshots for each syscall row.

Datasets:

- `/contexts/register_names`: labels for context columns.
- `/contexts/before`: two-dimensional array, one row per syscall.
- `/contexts/after`: two-dimensional array, one row per syscall.

Register order:

```text
rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags
```

The row index matches `/syscalls` row order. The `before` context is captured at the syscall breakpoint before executing the syscall. The `after` context is captured on the single-step event after the syscall completes.

For syscall arguments on Windows x64 syscall entry, the first four raw argument slots are usually:

```text
arg0 = r10
arg1 = rdx
arg2 = r8
arg3 = r9
```

Additional arguments are read from the user stack according to the decoded prototype.

## `/args`

`/args` contains one row per captured syscall argument.

Columns:

- `call_id`: syscall id, joins to `/syscalls.call_id`.
- `index`: argument index.
- `direction`: argument direction marker.
- `location`: where the value was found, such as register or stack.
- `value_kind`: scalar, pointer, buffer, struct, handle, string, or other kind marker.
- `name_sid`, `name`: argument name.
- `type_sid`, `type`: argument type.
- `raw_before`: raw argument value at entry.
- `raw_after`: raw argument value after return when available.
- `decode_status_before`: decode/read status at entry.
- `decode_status_after`: decode/read status after return.
- `decoded_before_blob`: blob id containing decoded TLV/JSON-like data before the syscall.
- `decoded_after_blob`: blob id containing decoded data after the syscall.
- `pointee_before_blob`: blob id containing raw pointee bytes before the syscall.
- `pointee_after_blob`: blob id containing raw pointee bytes after the syscall.

For pointer arguments, `raw_before` is usually the pointer address. The pointed-to bytes are in `/blob_bytes/<blob_id>` using `pointee_before_blob` and `pointee_after_blob`.

For example:

- `NtWriteFile` buffer bytes are typically in `pointee_before_blob`.
- `NtReadFile` output buffer bytes are typically in `pointee_after_blob`.
- `IO_STATUS_BLOCK` after-return contents are typically in `pointee_after_blob` or `decoded_after_blob`.

## `/blobs`

`/blobs` contains metadata for captured memory blobs. Raw bytes live under `/blob_bytes`.

Columns:

- `blob_id`: unique blob id.
- `source_address`: target-process virtual address where the bytes came from, or `0` for synthetic decoded blobs.
- `captured_size`: number of bytes stored.
- `requested_size`: number of bytes the tracer attempted to capture.
- `memory_protect`: memory protection metadata when known.
- `memory_state`: memory state metadata when known.
- `memory_type`: memory type metadata when known.
- `read_status`: `0` for successful reads, otherwise Windows error/status.
- `compression`: compression marker for the raw TCWT blob. H5 datasets may use HDF5 gzip compression independently.
- `reason_sid`, `reason`: reason for the blob, such as `stack-before`, `stack-after`, `arg-pointee-before`, `arg-pointee-after`, `decoded-tlv`, `process-state-peb`, or `process-state-teb`.
- `source_sid`, `source_label`: source label, often an argument name or `RSP`.

Blob ids are referenced by `/syscalls`, `/args`, `/memory_writes`, `/process_state`, and replay-effect tables.

## `/blob_bytes`

`/blob_bytes` contains raw byte datasets keyed by blob id:

```text
/runs/run_000/blob_bytes/1
/runs/run_000/blob_bytes/2
...
```

Each child dataset is a one-dimensional `uint8` array. These bytes are copied from `MEMORY_BLOB` records by default. They are HDF5-compressed with gzip by the converter.

If conversion used `--no-blob-bytes`, this group may be missing or incomplete. The normal secure-context output includes it.

## `/module_snapshots`

`/module_snapshots` records the fact that a time-aware loaded-module snapshot was emitted, usually at a syscall boundary.

Columns:

- `version`, `header_size`, `flags`: record metadata.
- `call_id`: syscall this snapshot is associated with.
- `pid`, `tid`: process/thread ids.
- `module_count`: number of module entries for this snapshot.
- `reason_sid`, `reason`: why the snapshot was emitted, usually `syscall-boundary`.

Join to `/module_snapshot_entries` using `call_id`.

## `/module_snapshot_entries`

`/module_snapshot_entries` contains one row per loaded module in each snapshot.

Columns:

- `call_id`: snapshot/syscall id.
- `pid`, `tid`: process/thread ids.
- `index`: entry index within the snapshot.
- `module_id`: trace-local module id.
- `base`: loaded module base.
- `size`: image size.
- `load_sequence`: module load sequence number.
- `unload_sequence`: module unload sequence number, normally `0` while loaded.
- `path_sid`, `path`: module path.
- `flags`: module flags.

Use this table to answer “which modules were loaded when syscall N happened?”

## `/syscall_module_context`

`/syscall_module_context` maps syscall entry and return addresses to module identity.

Columns:

- `version`, `header_size`, `flags`: record metadata.
- `call_id`: syscall id.
- `pid`, `tid`: process/thread ids.
- `entry_rip`: RIP at syscall entry.
- `return_rip`: caller return address captured from the stack at syscall entry.
- `entry_module_id`: module containing `entry_rip`.
- `entry_module_base`: base address of that module.
- `entry_module_offset`: `entry_rip - entry_module_base`.
- `return_module_id`: module containing `return_rip`.
- `return_module_base`: base address of return module.
- `return_module_offset`: `return_rip - return_module_base`.
- `entry_module_path_sid`, `entry_module_path`: module path for entry RIP.
- `return_module_path_sid`, `return_module_path`: module path for return RIP.

This table is critical for replay and translation because it tells you whether a syscall came from `ntdll.dll`, `win32u.dll`, or a direct syscall site in some other module/code region.

## `/memory_writes`

`/memory_writes` describes memory effects observed around a syscall using before/after blob ids.

Columns:

- `version`, `header_size`, `flags`: record metadata.
- `call_id`: syscall id.
- `pid`, `tid`: process/thread ids.
- `destination_address`: target address for the observed memory region.
- `size`: observed region size.
- `before_blob_id`: blob id containing bytes before the syscall, if available.
- `after_blob_id`: blob id containing bytes after the syscall, if available.
- `source_sid`, `source`: source label, usually an argument name or `stack`.
- `kind_sid`, `kind`: effect kind, such as `stack-after`, `pointee-after`, or `pointee-buffer-after`.
- `old_protect`: old page protection if applicable.
- `new_protect`: new page protection if applicable.

This table is where a replay engine can find exact output-memory changes. Join `before_blob_id` and `after_blob_id` to `/blob_bytes`.

## `/handles`

`/handles` contains handle lifecycle observations.

For `HANDLE_OBSERVED` rows, columns include:

- `object_id`: trace object id assigned to the handle.
- `call_id`: syscall that observed or created the handle.
- `pid`, `tid`: process/thread ids.
- `handle_value`: raw Windows handle value.
- `object_type_sid`, `object_type`: object type, such as `File`, `Section`, `Event`, or `Unknown`.
- `nt_name_sid`, `nt_name`: NT object name if resolved.
- `dos_name_sid`, `dos_name`: DOS path/name if resolved.
- `semantic_sid`, `semantic`: replay semantic category.
- `granted_access`: desired/granted access approximation.
- `attributes`: object attributes.
- `create_options`: create/open options.
- `share_access`: share mode for file-like objects.

For `HANDLE_CLOSED` rows, columns include:

- `object_id`
- `call_id`
- `handle_value`
- `pid`
- `tid`

Use `/handles` for lifecycle events and `/handle_snapshots` for point-in-time handle state.

## `/handle_snapshots`

`/handle_snapshots` records per-call handle table snapshots.

Columns:

- `version`, `header_size`, `flags`: record metadata.
- `call_id`: syscall id.
- `pid`, `tid`: process/thread ids.
- `handle_count`: number of entries in this snapshot.
- `reason_sid`, `reason`: why the snapshot was emitted.

Join to `/handle_snapshot_entries` using `call_id`.

## `/handle_snapshot_entries`

`/handle_snapshot_entries` contains one row per handle in a handle snapshot.

Columns:

- `call_id`
- `pid`
- `tid`
- `index`: entry index within the snapshot.
- `handle_value`: raw Windows handle value.
- `object_id`: trace object id.
- `object_type_sid`, `object_type`
- `semantic_sid`, `semantic`
- `flags`

Use this table to reconstruct which handles were live when a syscall occurred.

## `/objects`

`/objects` stores semantic object observations.

Columns:

- `version`, `header_size`, `flags32`: record metadata.
- `object_id`: trace object id.
- `call_id`: related syscall id.
- `pid`, `tid`: process/thread ids.
- `handle_value`: handle associated with the object.
- `object_type_sid`, `object_type`: object type string.
- `kernel_name_sid`, `kernel_name`: kernel object name if resolved.
- `semantic_sid`, `semantic`: semantic model category.
- `source_sid`, `source`: source syscall/context.
- `granted_access`: access rights.
- `attributes`: object attributes.
- `flags`: object observation flags.

Join this with `/handles.object_id`, `/handle_snapshot_entries.object_id`, and replay handle maps.

## `/paths`

`/paths` combines observed paths and translated paths.

For `PATH_OBSERVED` rows, columns include:

- `path_id`
- `call_id`
- `pid`
- `tid`
- `nt_path_sid`, `nt_path`
- `dos_path_sid`, `dos_path`
- `root_path_sid`, `root_path`
- `semantic_sid`, `semantic`
- `source_sid`, `source`
- `flags`

For `PATH_TRANSLATION` rows, columns include:

- `path_id`
- `call_id`
- `pid`
- `tid`
- `nt_path_sid`, `nt_path`
- `dos_path_sid`, `dos_path`
- `device_path_sid`, `device_path`
- `normalized_replay_path_sid`, `normalized_replay_path`
- `source_sid`, `source`
- `flags`

Use this table to map Windows object paths into normalized replay paths.

## `/semantic_gaps`

`/semantic_gaps` marks syscalls that were captured but not fully modeled semantically.

Columns:

- `version`, `header_size`, `flags32`
- `call_id`
- `syscall_number`
- `syscall_name_sid`, `syscall_name`
- `reason_sid`, `reason`
- `required_model_sid`, `required_model`
- `flags`

This table is useful for prioritizing future replay-model work.

## `/thread_timeline`

`/thread_timeline` records thread lifecycle and syscall-timeline events.

Columns:

- `version`, `header_size`, `flags`
- `event_id`: monotonic timeline event id.
- `call_id`: syscall id for syscall-associated events, or `0`.
- `pid`, `tid`
- `thread_seq`: trace-local thread sequence.
- `qpc_timestamp`
- `filetime_utc`
- `event_sid`, `event`: event name such as `thread-start`, `thread-end`, or syscall transition labels.
- `detail_sid`, `detail`: optional detail string.

Use this to reconstruct per-thread ordering alongside `/syscalls`.

## `/process_state`

`/process_state` stores process/thread state snapshots around syscalls.

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `peb_address`: process PEB address.
- `teb_address`: current thread TEB address.
- `stack_base`: TEB-derived stack base when available.
- `stack_limit`: TEB-derived stack limit when available.
- `process_parameters`: PEB process parameters pointer when available.
- `peb_blob_id`: blob id for captured PEB bytes.
- `teb_blob_id`: blob id for captured TEB bytes.
- `reason_sid`, `reason`
- `status`

Join `peb_blob_id` and `teb_blob_id` to `/blob_bytes` for raw bytes.

## `/transitions`

`/transitions` records non-syscall transitions such as module loads/unloads and exception-related events.

Columns:

- `version`, `header_size`, `flags`
- `event_id`: timeline event id.
- `call_id`: related syscall id, often `0` for module events.
- `pid`, `tid`
- `rip`: event address or module base depending on event kind.
- `target`: secondary target address if applicable.
- `kind_sid`, `kind`: event kind, such as `module-load` or `module-unload`.
- `detail_sid`, `detail`: path or event detail.
- `qpc_timestamp`
- `filetime_utc`

Use this table with `/modules` and `/module_snapshots` to understand loader state changes.

## Pre-Syscall Execution Trace

The pre-syscall execution trace captures execution from the main EXE entry point until the first observed syscall-site breakpoint. It is emitted before normal syscall completion rows and is meant to preserve startup control flow that happens before the first syscall boundary.

The tracer installs a temporary breakpoint at the main executable entry point, restores that byte when hit, enables x64 trap-flag single stepping on the entry thread, records each instruction transition, and stops this section when a syscall-site breakpoint is reached. This first-syscall boundary is raw-site based and is not limited to the `--syscalls` filter used for `SYSCALL_COMPLETE` rows.

The pre-syscall groups are:

- `/pre_syscall_trace_begin`
- `/pre_syscall_trace_steps`
- `/pre_syscall_trace_end`
- `/pre_syscall_memory_writes`
- `/between_syscall_trace_begin`
- `/between_syscall_trace_steps`
- `/between_syscall_trace_end`
- `/between_syscall_memory_writes`
- `/between_syscall_memory_accesses`
- `/between_syscall_pointer_blobs`
- `/between_syscall_live_context`
- `/decision_call_stacks`
- `/decision_branches`
- `/decision_rip_windows`
- `/module_ids`
- `/string_ids`

Stack bytes referenced by these groups are ordinary `/blobs` and `/blob_bytes/<blob_id>` entries.

### `/pre_syscall_trace_begin`

`/pre_syscall_trace_begin` has one row for the start of the EXE-entry trace.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`: pre-syscall trace id. For the single-child v1 tracer this is normally `1`.
- `pid`, `tid`: process and entry thread ids.
- `exe_base`: main executable image base.
- `exe_entry_rip`: resolved EXE entry-point RIP.
- `qpc_timestamp`
- `filetime_utc`
- `initial_stack_blob_id`: stack snapshot blob captured at EXE entry.
- `reason_sid`, `reason`: normally `exe-entry`.
- `reserved`
- `ctx_rax`, `ctx_rbx`, `ctx_rcx`, `ctx_rdx`, `ctx_rsi`, `ctx_rdi`, `ctx_rbp`, `ctx_rsp`, `ctx_r8`, `ctx_r9`, `ctx_r10`, `ctx_r11`, `ctx_r12`, `ctx_r13`, `ctx_r14`, `ctx_r15`, `ctx_rip`, `ctx_eflags`: full GPR context at EXE entry.

Join `initial_stack_blob_id` to `/blob_bytes/<blob_id>` for the raw stack window.

### `/pre_syscall_trace_steps`

`/pre_syscall_trace_steps` has one row per single-step transition between EXE entry and the first syscall-site breakpoint.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `step_index`: monotonic instruction-step index starting at `1`.
- `pid`, `tid`
- `qpc_timestamp`
- `filetime_utc`
- `rip_before`: RIP before the stepped instruction.
- `rip_after`: RIP after the stepped instruction.
- `module_id`: module containing `rip_after`, if resolved.
- `module_base`
- `module_offset`: `rip_after - module_base`.
- `stack_before_blob_id`: stack-window blob before the step.
- `stack_after_blob_id`: stack-window blob after the step.
- `module_path_sid`, `module_path`: module path for `rip_after`.
- `event_sid`, `event`: normally `single-step`.
- `before_rax`, `before_rbx`, `before_rcx`, `before_rdx`, `before_rsi`, `before_rdi`, `before_rbp`, `before_rsp`, `before_r8`, `before_r9`, `before_r10`, `before_r11`, `before_r12`, `before_r13`, `before_r14`, `before_r15`, `before_rip`, `before_eflags`: register context before the instruction.
- `after_rax`, `after_rbx`, `after_rcx`, `after_rdx`, `after_rsi`, `after_rdi`, `after_rbp`, `after_rsp`, `after_r8`, `after_r9`, `after_r10`, `after_r11`, `after_r12`, `after_r13`, `after_r14`, `after_r15`, `after_rip`, `after_eflags`: register context after the instruction.

This table is the primary RIP-transition table. It can be used to reconstruct the exact observed control-flow path from EXE entry to the first syscall boundary.

### `/pre_syscall_trace_end`

`/pre_syscall_trace_end` has one row for the end of the EXE-entry trace.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `step_count`: number of single-step rows emitted.
- `pid`, `tid`
- `qpc_timestamp`
- `filetime_utc`
- `first_syscall_site_id`: syscall-site id that stopped the pre-trace.
- `first_syscall_address`: syscall instruction address.
- `first_syscall_number`: raw syscall number in `EAX/RAX` at the site.
- `first_syscall_name_sid`, `first_syscall_name`: resolved syscall name if known.
- `reason_sid`, `reason`: usually `first-syscall`; `step-limit` means the safety step limit was reached before a syscall site.
- `reserved`
- `final_stack_blob_id`: final stack snapshot blob.
- `ctx_rax`, `ctx_rbx`, `ctx_rcx`, `ctx_rdx`, `ctx_rsi`, `ctx_rdi`, `ctx_rbp`, `ctx_rsp`, `ctx_r8`, `ctx_r9`, `ctx_r10`, `ctx_r11`, `ctx_r12`, `ctx_r13`, `ctx_r14`, `ctx_r15`, `ctx_rip`, `ctx_eflags`: final context at the end boundary.

When `reason` is `first-syscall`, the normal syscall breakpoint handler continues after this record and may write a `SYSCALL_COMPLETE` later if the syscall passes the trace filter.

### `/pre_syscall_memory_writes`

`/pre_syscall_memory_writes` records observed stack-window changes during the pre-syscall single-step section.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `step_index`: step that produced the observed change.
- `pid`, `tid`
- `destination_address`: stack address for the after snapshot.
- `size`: captured stack-window size.
- `before_blob_id`: stack blob before the step.
- `after_blob_id`: stack blob after the step.
- `kind_sid`, `kind`: normally `stack-after-step`.
- `source_sid`, `source`: normally `pre-syscall-stack`.

This table currently represents stack-window writes/changes by comparing before/after stack blob ids. It does not claim to identify every non-stack memory write made before the first syscall.

## Between-Syscall Execution Trace

The between-syscall execution trace captures instruction transitions after completed syscalls. Each boundary starts after syscall `N` returns and stops at the next syscall-site breakpoint, so the tables describe execution between syscall `N -> N+1` for every captured boundary unless tracing is ended by timeout, process exit, or the per-boundary safety step limit.

This section is distinct from `/pre_syscall_*`: the pre-syscall section starts at the EXE entry point and stops at the first observed syscall site; the between-syscall section starts after a syscall returns and stops at the next syscall-site breakpoint.

The between-syscall groups are:

- `/between_syscall_trace_begin`
- `/between_syscall_trace_steps`
- `/between_syscall_trace_end`
- `/between_syscall_memory_writes`
- `/between_syscall_memory_accesses`
- `/between_syscall_pointer_blobs`
- `/between_syscall_live_context`

These groups include callback/return boundary metadata, RIP transitions, full before/after GPR snapshots, expanded stack-window snapshots, stack changes, decoded memory dereference metadata, pointer-followed blobs, boundary PEB/TEB/private-state blobs, and bounded sampled before/after memory blobs for writable EXE image regions and writable/private ntdll regions.

The stack blob ids in this section reference an expanded live frame window around the stack VAD containing `rsp`. Current v1 capture uses a minimum 16 KiB stack window and a bounded 64 KiB maximum to avoid unbounded trace growth.

### `/between_syscall_trace_begin`

`/between_syscall_trace_begin` has one row for each post-syscall boundary that starts being traced.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`: `1` means syscall 1->2, `2` means syscall 2->3, and in general `N` means syscall N->N+1.
- `from_call_id`: syscall call id that just returned.
- `from_global_syscall_seq`: global syscall sequence that just returned.
- `pid`, `tid`
- `from_syscall_number`
- `from_syscall_name_sid`, `from_syscall_name`
- `qpc_timestamp`
- `filetime_utc`
- `start_stack_blob_id`: stack snapshot after the source syscall returned.
- `return_rip`: RIP after the source syscall returned.
- `reason_sid`, `reason`: normally `post-syscall-return`.
- `reserved`
- `ctx_rax`, `ctx_rbx`, `ctx_rcx`, `ctx_rdx`, `ctx_rsi`, `ctx_rdi`, `ctx_rbp`, `ctx_rsp`, `ctx_r8`, `ctx_r9`, `ctx_r10`, `ctx_r11`, `ctx_r12`, `ctx_r13`, `ctx_r14`, `ctx_r15`, `ctx_rip`, `ctx_eflags`: register context at the boundary start.

### `/between_syscall_trace_steps`

`/between_syscall_trace_steps` has one row per single-step transition between the source syscall return and the next syscall-site breakpoint.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `qpc_timestamp`
- `filetime_utc`
- `rip_before`
- `rip_after`
- `module_id`
- `module_base`
- `module_offset`
- `stack_before_blob_id`
- `stack_after_blob_id`
- `module_path_sid`, `module_path`
- `event_sid`, `event`: normally `single-step`.
- `before_rax`, `before_rbx`, `before_rcx`, `before_rdx`, `before_rsi`, `before_rdi`, `before_rbp`, `before_rsp`, `before_r8`, `before_r9`, `before_r10`, `before_r11`, `before_r12`, `before_r13`, `before_r14`, `before_r15`, `before_rip`, `before_eflags`
- `after_rax`, `after_rbx`, `after_rcx`, `after_rdx`, `after_rsi`, `after_rdi`, `after_rbp`, `after_rsp`, `after_r8`, `after_r9`, `after_r10`, `after_r11`, `after_r12`, `after_r13`, `after_r14`, `after_r15`, `after_rip`, `after_eflags`

Use this table to reconstruct the control-flow path between syscall boundaries.

### `/between_syscall_trace_end`

`/between_syscall_trace_end` has one row for each traced boundary end.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_count`
- `from_call_id`
- `to_call_id`: currently `0` because the next syscall call id is assigned after the breakpoint is processed.
- `to_syscall_site_id`
- `to_syscall_address`
- `pid`, `tid`
- `to_syscall_number`
- `to_syscall_name_sid`, `to_syscall_name`
- `qpc_timestamp`
- `filetime_utc`
- `final_stack_blob_id`
- `reason_sid`, `reason`: normally `next-syscall`; `step-limit` means the bounded step cap was hit.
- `reserved`
- `ctx_rax`, `ctx_rbx`, `ctx_rcx`, `ctx_rdx`, `ctx_rsi`, `ctx_rdi`, `ctx_rbp`, `ctx_rsp`, `ctx_r8`, `ctx_r9`, `ctx_r10`, `ctx_r11`, `ctx_r12`, `ctx_r13`, `ctx_r14`, `ctx_r15`, `ctx_rip`, `ctx_eflags`

### `/between_syscall_memory_writes`

`/between_syscall_memory_writes` records observed memory changes between syscall boundaries.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_index`: instruction step for stack changes; final step or `0` for sampled non-stack region changes.
- `pid`, `tid`
- `destination_address`
- `size`
- `before_blob_id`
- `after_blob_id`
- `kind_sid`, `kind`: examples include `stack-after-step`, `exe-import-thunk-or-writable-image`, and `ntdll-private-writable`.
- `source_sid`, `source`: examples include `between-syscall-stack`, `exe-image-writable`, and `ntdll-private`.

Stack rows are emitted when the stack snapshot changes after a step. Non-stack rows compare bounded samples of writable main-EXE image regions and writable/private ntdll regions captured at boundary begin/end. These rows provide raw before/after evidence for import/thunk resolution and private loader/runtime writes that are not themselves syscall effects.

### `/between_syscall_memory_accesses`

`/between_syscall_memory_accesses` records decoded memory dereferences for between-syscall instructions. It is the table to use when you need exact read/write source or destination addresses rather than inferred pointer blobs.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_index`: single-step index that executed the instruction.
- `pid`, `tid`
- `rip`: instruction address that performed the memory access.
- `effective_address`: decoded effective address.
- `size`: decoded access size in bytes.
- `before_blob_id`: bytes at `effective_address` before the instruction step.
- `after_blob_id`: bytes at `effective_address` after the instruction step.
- `access_kind_sid`, `access_kind`: `read`, `write`, `read-write`, `call-target`, or `unknown`.
- `classification_sid`, `classification`: pointer classification such as `stack-pointer`, `ntdll-module-pointer`, `main-module-pointer`, `module-pointer`, `heap-or-private-pointer`, `mapped-pointer`, `handle-like-or-scalar`, or `plain-scalar`.
- `base_reg`, `index_reg`, `scale`, `displacement`: decoded address-expression components. Register numbers use the x64 ModRM order: `0=rax`, `1=rcx`, `2=rdx`, `3=rbx`, `4=rsp`, `5=rbp`, `6=rsi`, `7=rdi`, `8=r8`, through `15=r15`; `-1` means absent.
- `instruction_blob_id`: raw instruction bytes used by the decoder.
- `reserved`

Join `before_blob_id`, `after_blob_id`, and `instruction_blob_id` to `/blob_bytes/<blob_id>`.

The v1 decoder covers common x64 ModRM/SIB memory operands. For unsupported instructions, `/between_syscall_trace_steps` still contains the RIP transition and register snapshots.

### `/between_syscall_pointer_blobs`

`/between_syscall_pointer_blobs` stores pointee captures for live register values and stack-slot values observed during between-syscall stepping.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `pointer_value`: value that was treated as a possible pointer.
- `region_base`, `region_size`: memory region returned by `VirtualQueryEx`.
- `blob_id`: captured pointee bytes, currently bounded to 4 KiB per observed pointer range.
- `source_sid`, `source`: examples include `reg:rax`, `reg:rcx`, or `stack-slot:0`.
- `classification_sid`, `classification`: stable pointer/scalar classification.
- `access_kind_sid`, `access_kind`: usually `live-pointer` or `live-stack-pointer`.
- `reserved`

Join `blob_id` to `/blob_bytes/<blob_id>`.

### `/between_syscall_live_context`

`/between_syscall_live_context` records boundary start/end memory context that is not represented by syscall entry/exit alone.

Columns:

- `version`, `header_size`, `flags`
- `trace_id`
- `boundary_index`
- `step_index`: `0` for boundary start; final step count for boundary end.
- `pid`, `tid`
- `stage_sid`, `stage`: `between-start` or `between-end`.
- `reserved`
- `peb_address`
- `teb_address`
- `process_parameters`
- `process_heap`
- `ldr`
- `stack_blob_id`
- `peb_blob_id`
- `teb_blob_id`
- `process_parameters_blob_id`
- `process_heap_blob_id`
- `ldr_blob_id`

Join all `*_blob_id` fields to `/blob_bytes/<blob_id>`. These blobs are intended to preserve private loader/runtime state, PEB/TEB state, process parameters, heap metadata windows, and loader-list state needed to reason about early helper paths and the next syscall boundary.

## Decision Diagnostics

Decision diagnostics describe the control-flow evidence around syscall boundaries. These tables are intended for divergence diagnosis: which call stack reached the syscall, which conditional branches immediately preceded it, and which RIPs retired immediately before and after the boundary.

### `/module_ids`

`/module_ids` is a run-local normalized module table.

Columns:

- `module_id`
- `path_string_id`
- `path`
- `base`
- `size`

Use `module_id` to join decision rows to loaded modules without repeating full paths in every row.

### `/string_ids`

`/string_ids` is a run-local normalized string table.

Columns:

- `string_id`
- `value`

This mirrors `/strings` with names that make ID indirection explicit for downstream tools.

### `/decision_call_stacks`

`/decision_call_stacks` has one row per captured call-stack frame at syscall entry or syscall exit.

Columns:

- `version`, `header_size`, `flags`
- `call_stack_id`: stable id shared by all frames in one captured stack.
- `boundary_index`: syscall sequence number for the boundary.
- `step_index`: `0` for syscall entry/exit stack captures.
- `pid`, `tid`
- `phase_sid`, `phase`: `entry` or `exit`.
- `frame_index`
- `rip`
- `rsp`
- `rbp`
- `module_id`
- `module_base`
- `module_offset`
- `unwind_status_sid`, `unwind_status`: `context`, `stack-scan`, or `stack-read-failed`.
- `reserved`

The v1 tracer emits frame 0 directly from the captured x64 context and scans later return-address candidates from the user stack. This is intentionally conservative and does not claim full Windows unwind metadata fidelity.

### `/decision_branches`

`/decision_branches` contains the final decoded conditional branches before a syscall boundary.

Columns:

- `version`, `header_size`, `flags`
- `call_stack_id`: entry call-stack id for the syscall boundary.
- `boundary_index`
- `step_index`: between-syscall step that executed the branch.
- `order_from_syscall`: negative order; `-1` is closest to the syscall.
- `pid`, `tid`
- `rip`
- `module_id`
- `module_base`
- `module_offset`
- `fallthrough_target`
- `taken_target`
- `was_taken`
- `operand_blob_id`: `0` in the current implementation unless a cheap operand blob is added later.

The current branch decoder covers x64 `Jcc rel8` and `0F 8x rel32` conditional branches observed through the between-syscall trap-flag stream.

### `/decision_rip_windows`

`/decision_rip_windows` contains compact RIP windows surrounding a syscall boundary.

Columns:

- `version`, `header_size`, `flags`
- `call_stack_id`
- `boundary_index`
- `step_index`
- `order_index`: negative for previous RIPs before syscall entry; positive for RIPs after syscall exit.
- `pid`, `tid`
- `phase_sid`, `phase`: `pre-entry` or `post-exit`.
- `rip`
- `module_id`
- `module_base`
- `module_offset`

`pre-entry` rows contain up to the previous 16 retired RIPs before the syscall. `post-exit` rows contain up to the first 16 retired RIPs after the syscall returns, when between-syscall tracing is active.

## Heap, Object, Handle, And Loader Diagnostics

These groups materialize A5-A9 post-barrier diagnostics. They are not stored under `/replay`; they are run-local semantic evidence for diagnosing why a syscall path diverged.

### `/heap_snapshots`

`/heap_snapshots` stores structured qword fields from the process heap header window at between-syscall boundary start/end.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `phase_sid`, `phase`: `between-start` or `between-end`.
- `value_kind_sid`, `value_kind`: currently `u64`.
- `heap_base`
- `heap_region_size`
- `field_offset`
- `value`
- `target_structure_id`
- `classification_sid`, `classification`
- `reserved`

The v1 tracer emits `ProcessHeap + 0x0..0x800` as qword fields when the heap is readable.

### `/heap_field_events`

`/heap_field_events` records tracked heap qword changes caused by decoded between-syscall guest writes.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `heap_base`
- `field_offset`
- `old_value`
- `new_value`
- `writer_rip`
- `writer_module_id`
- `writer_module_offset`
- `call_stack_id`

### `/heap_write_events`

`/heap_write_events` records between-syscall writes whose destination falls inside the current process heap region.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `destination_address`
- `size`
- `before_blob_id`
- `after_blob_id`
- `writer_rip`
- `writer_module_id`
- `writer_module_offset`
- `write_source_kind_sid`, `write_source_kind`: currently `guest-instruction`.
- `reserved`
- `target_structure_id`

Join `before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`.

### `/object_instances`

`/object_instances` records handle-backed objects when the tracer observes a successful create/open result.

Columns:

- `version`, `header_size`, `flags`
- `object_id`
- `first_boundary_index`
- `pid`, `tid`
- `object_kind_sid`, `object_kind`
- `source_sid`, `source`
- `guest_address`
- `creator_rip`
- `creator_module_id`
- `creator_module_offset`
- `creator_call_stack_id`
- `related_handle`
- `parent_object_id`
- `backing_heap_base`
- `initial_blob_id`

### `/object_field_events`

`/object_field_events` is reserved for object field mutations when the tracer can associate a write with a known guest object.

Columns:

- `version`, `header_size`, `flags`
- `object_id`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `field_offset`
- `old_value`
- `new_value`
- `writer_rip`
- `writer_module_id`
- `writer_module_offset`
- `call_stack_id`

This table may be empty for traces where no write can be associated with a recognized object instance.

### `/handle_state`

`/handle_state` stores per-boundary logical handle/object state when `--capture-handles` is enabled.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `pid`, `tid`
- `handle_value`
- `object_id`
- `object_kind_sid`, `object_kind`
- `granted_access`
- `handle_attributes`
- `reserved`
- `creator_syscall_index`
- `creator_rip`

### `/handle_events`

`/handle_events` stores handle lifecycle events.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `handle_value`
- `event_kind_sid`, `event_kind`: `create`, `open`, or `close`.
- `reserved`
- `object_id`
- `rip`

### `/loader_state`

`/loader_state` stores loaded-module state at between-syscall boundaries.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `pid`, `tid`
- `module_id`
- `base`
- `size`
- `load_count`
- `flags32`
- `reserved`
- `ldr_entry_blob_id`

### `/loader_write_events`

`/loader_write_events` records writes to PEB, TEB, ntdll image/global state, or other loaded module images.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `target_kind_sid`, `target_kind`: `PEB`, `TEB`, `ntdll-global`, or `module-image`.
- `reserved`
- `target_address`
- `size`
- `before_blob_id`
- `after_blob_id`
- `writer_rip`
- `writer_module_id`
- `writer_module_offset`
- `call_stack_id`

Join `before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`.

## Helper, Pointer, And Barrier-Focus Diagnostics

These groups materialize A10-A13. They connect syscall boundaries to helper caller chains, helper argument context, semantic pointer rows, and focused views for the EasyGUI 67/68 barrier.

### `/helper_chains`

`/helper_chains` stores helper/caller chain frames leading to a syscall boundary.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `syscall_index`
- `helper_chain_id`
- `pid`, `tid`
- `depth`
- `reserved`
- `rip`
- `module_id`
- `module_offset`

The v1 tracer derives these rows from the syscall-entry context and stack return-address candidates, up to eight levels.

### `/helper_alloc_context`

`/helper_alloc_context` stores syscall/helper argument context and available pointee blobs.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `helper_chain_id`
- `pid`, `tid`
- `helper_rip`
- `helper_module_id`
- `helper_module_offset`
- `arg_index`
- `arg_name_sid`, `arg_name`
- `raw_value`
- `pointee_blob_id`
- `related_object_id`
- `related_heap_base`

Join `pointee_blob_id` to `/blob_bytes/<blob_id>` when nonzero.

### `/pointer_semantics`

`/pointer_semantics` annotates followed pointers with source and classification metadata.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `source_kind_sid`, `source_kind`: examples include `register` and `stack slot`.
- `classification_sid`, `classification`
- `source_address`
- `source_rip`
- `pointer_value`
- `region_base`
- `region_size`
- `object_id`
- `structure_id`
- `blob_id`

Join `blob_id` to `/blob_bytes/<blob_id>`.

### `/barrier_focus_links`

`/barrier_focus_links` is the flat generic cross-reference table for focused barriers.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `focus_sid`, `focus`: currently `easygui_67_68`.
- `category_sid`, `category`: `helper_chains`, `object_reads`, `heap_transitions`, or `focused_blobs`.
- `label_sid`, `label`
- `reserved`
- `rip`
- `address`
- `blob_id`
- `related_object_id`
- `related_heap_base`
- `helper_chain_id`
- `field_offset`
- `value`

### `/barrier_focus/easygui_67_68/*`

The converter also materializes focused views under:

- `/barrier_focus/easygui_67_68/helper_chains`
- `/barrier_focus/easygui_67_68/object_reads`
- `/barrier_focus/easygui_67_68/heap_transitions`
- `/barrier_focus/easygui_67_68/focused_blobs`

These are filtered views of `/barrier_focus_links` by `category`. They keep the same columns as the flat table, making it cheap to inspect just the current barrier without scanning unrelated focus rows.

For the EasyGUI 67/68 focus preset, the tracer tags helper-chain rows, pointer/object read rows, heap transition rows, and focused blobs for `rbx`, `rbx+0x90`, `rbx+0x170`, `rdi`, and heap-node offsets `+0x1d30`, `+0x1d90`, `+0x1e50`, `+0x1ed0`, `+0x1f10`, and `+0x2060` when those values are observable.

### `/recognized_structures`

`/recognized_structures` assigns stable structure ids to recognized runtime structures.

Columns:

- `version`, `header_size`, `flags`
- `structure_id`
- `first_boundary_index`
- `pid`, `tid`
- `structure_kind_sid`, `structure_kind`: examples include `PEB`, `TEB`, `PEB_LDR_DATA`, `RTL_USER_PROCESS_PARAMETERS`, `ProcessHeap`, and `handle-backed-object`.
- `reserved`
- `base_address`
- `owner_object_id`
- `owner_heap_base`

### `/write_provenance`

`/write_provenance` is the unified write provenance table for heap and loader/private writes.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `step_index`
- `pid`, `tid`
- `destination_address`
- `size`
- `before_blob_id`
- `after_blob_id`
- `writer_rip`
- `writer_module_id`
- `writer_module_offset`
- `write_source_kind_sid`, `write_source_kind`
- `reserved`
- `helper_chain_id`

Join `before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`.

### `/decision_hotspots`

`/decision_hotspots` stores compact summaries for high-signal decision evidence.

Columns:

- `version`, `header_size`, `flags`
- `boundary_index`
- `pid`, `tid`
- `hotspot_kind_sid`, `hotspot_kind`
- `summary_string_sid`, `summary_string`
- `primary_rip`
- `module_id`
- `module_offset`
- `related_heap_base`
- `related_object_id`

Hotspot kinds include conditional branches, helper chains, heap field transitions, object observations, and loader/private writes.

## `/replay`

`/replay` groups replay-oriented semantic summaries. These records do not implement Windows semantics by themselves; they label the data a replay or compatibility layer needs.

### `/replay/syscall_results`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `syscall_number`
- `syscall_name_sid`, `syscall_name`
- `semantic_sid`, `semantic`
- `canonical_status_sid`, `canonical_status`
- `raw_return`
- `replay_return`
- `output_blob_id`

This table summarizes syscall result values and links to output blobs when a primary output buffer is known.

### `/replay/handle_maps`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `handle_value`
- `object_id`
- `object_type_sid`, `object_type`
- `semantic_sid`, `semantic`

This maps raw Windows handle values to trace object ids.

### `/replay/memory_effects`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `syscall_name_sid`, `syscall_name`
- `effect_sid`, `effect`
- `base_address`
- `size`
- `old_protect`
- `new_protect`
- `status`

This represents virtual memory effects such as allocate, free, protect, map, and unmap.

### `/replay/file_effects`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `syscall_name_sid`, `syscall_name`
- `effect_sid`, `effect`
- `object_id`
- `handle_value`
- `offset`
- `size`
- `blob_id`
- `status`

This represents file create/open/read/write/query/set effects. For read/write effects, `blob_id` points to the bytes involved.

### `/replay/registry_effects`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `syscall_name_sid`, `syscall_name`
- `effect_sid`, `effect`
- `object_id`
- `handle_value`
- `value_name_sid`, `value_name`
- `data_blob_id`
- `status`

This represents registry key/value effects.

### `/replay/wait_effects`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `pid`, `tid`
- `syscall_name_sid`, `syscall_name`
- `effect_sid`, `effect`
- `handle_value`
- `object_id`
- `timeout_ptr`
- `status`

This represents waits, timeouts, and synchronization-related syscall outcomes.

### `/replay/model_required`

Columns:

- `version`, `header_size`, `flags`
- `call_id`
- `syscall_number`
- `syscall_name_sid`, `syscall_name`
- `subsystem_sid`, `subsystem`
- `required_model_sid`, `required_model`
- `reason_sid`, `reason`
- `readiness_sid`, `readiness`

This table describes semantic models needed for replay or cross-platform implementation.

### `/replay/readiness`

Columns:

- `version`, `header_size`, `flags`
- `subsystem_sid`, `subsystem`
- `readiness_sid`, `readiness`
- `supported_count`
- `gap_count`
- `syscall_count`
- `reserved`

This table summarizes replay readiness by subsystem.

## Common Joins

Use these joins for analysis:

- Syscall to arguments: `/syscalls.call_id == /args.call_id`
- Syscall to raw stack: `/syscalls.stack_before_blob` or `stack_after_blob` to `/blob_bytes/<blob_id>`
- Argument to raw pointee bytes: `/args.pointee_before_blob` or `pointee_after_blob` to `/blob_bytes/<blob_id>`
- Syscall to module origin: `/syscalls.call_id == /syscall_module_context.call_id`
- Syscall to loaded module set: `/syscalls.call_id == /module_snapshots.call_id == /module_snapshot_entries.call_id`
- Syscall to memory effects: `/syscalls.call_id == /memory_writes.call_id`
- Syscall to handle state: `/syscalls.call_id == /handle_snapshots.call_id == /handle_snapshot_entries.call_id`
- Handle to object: `/handles.object_id == /objects.object_id`
- Replay result to syscall: `/replay/syscall_results.call_id == /syscalls.call_id`
- File read/write bytes: `/replay/file_effects.blob_id` to `/blob_bytes/<blob_id>`
- Pre-syscall trace stack bytes: `/pre_syscall_trace_steps.stack_before_blob_id` or `stack_after_blob_id` to `/blob_bytes/<blob_id>`
- Pre-syscall stack changes: `/pre_syscall_memory_writes.before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`
- Between-syscall trace stack bytes: `/between_syscall_trace_steps.stack_before_blob_id` or `stack_after_blob_id` to `/blob_bytes/<blob_id>`
- Between-syscall sampled memory changes: `/between_syscall_memory_writes.before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`
- Between-syscall exact memory accesses: `/between_syscall_memory_accesses.before_blob_id`, `after_blob_id`, and `instruction_blob_id` to `/blob_bytes/<blob_id>`
- Between-syscall pointer-followed bytes: `/between_syscall_pointer_blobs.blob_id` to `/blob_bytes/<blob_id>`
- Between-syscall live context: `/between_syscall_live_context.stack_blob_id`, `peb_blob_id`, `teb_blob_id`, `process_parameters_blob_id`, `process_heap_blob_id`, and `ldr_blob_id` to `/blob_bytes/<blob_id>`
- Heap writes: `/heap_write_events.before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`
- Loader/private writes: `/loader_write_events.before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`
- Object initial bytes: `/object_instances.initial_blob_id` to `/blob_bytes/<blob_id>` when nonzero
- Helper allocation context: `/helper_alloc_context.pointee_blob_id` to `/blob_bytes/<blob_id>` when nonzero
- Pointer semantics: `/pointer_semantics.blob_id` to `/blob_bytes/<blob_id>`
- Barrier focused blobs: `/barrier_focus_links.blob_id` or `/barrier_focus/easygui_67_68/focused_blobs.blob_id` to `/blob_bytes/<blob_id>`
- Unified write provenance: `/write_provenance.before_blob_id` and `after_blob_id` to `/blob_bytes/<blob_id>`

## Practical Examples

List syscall counts by name:

```python
import collections
import h5py

with h5py.File("easygui_10_10000_updated.h5", "r") as h:
    for run_name, run in h["runs"].items():
        names = [x.decode() if isinstance(x, bytes) else str(x) for x in run["syscalls"]["syscall_name"][:]]
        print(run_name, collections.Counter(names).most_common(10))
```

Read the bytes written by `NtWriteFile`:

```python
import h5py

with h5py.File("trace.h5", "r") as h:
    run = h["runs"]["run_000"]
    syscalls = run["syscalls"]
    args = run["args"]
    names = [x.decode() if isinstance(x, bytes) else str(x) for x in syscalls["syscall_name"][:]]
    call_ids = syscalls["call_id"][:]

    write_calls = {int(call_ids[i]) for i, name in enumerate(names) if name == "NtWriteFile"}
    for i, call_id in enumerate(args["call_id"][:]):
        if int(call_id) in write_calls:
            arg_name = args["name"][i].decode() if isinstance(args["name"][i], bytes) else str(args["name"][i])
            if arg_name == "Buffer":
                blob_id = int(args["pointee_before_blob"][i])
                data = bytes(run["blob_bytes"][str(blob_id)][:])
                print(call_id, data[:64])
```

Find win32u GUI/GDI syscall rows:

```python
import h5py

with h5py.File("easygui_10_10000_updated.h5", "r") as h:
    run = h["runs"]["run_000"]
    ns = run["syscalls"]["namespace"][:]
    names = run["syscalls"]["syscall_name"][:]
    for i, value in enumerate(ns):
        if int(value) == 2:
            name = names[i].decode() if isinstance(names[i], bytes) else str(names[i])
            print(i, name)
```

## Interpretation Notes

The H5 file is intentionally redundant. For example, syscall names appear both as string ids and resolved strings, and module identity is present in module load records, module snapshots, and syscall module context records. This makes the file easier to use in different analysis workflows without constantly re-parsing raw TCWT payloads.

Raw bytes are the most important data for deterministic replay. Semantic rows such as `/replay/file_effects` and `/memory_writes` explain what the bytes mean, but `/blob_bytes` contains the exact stack, pointee, decoded, PEB, and TEB bytes captured by the tracer.

General Windows-on-Linux syscall implementation still requires semantic models for NT object namespaces, file sharing, registry hives, sections, synchronization, GUI/win32k, security, process/thread behavior, time, and scheduling. The H5 file provides captured evidence and replay inputs; it does not replace those models.
