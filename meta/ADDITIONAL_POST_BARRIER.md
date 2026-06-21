# Additional Post-Barrier Capture Plan

This document describes the additional capture needed to break through the long-standing post-`#67` divergence in `tc-winrun-nc`, while also generalizing the tracing format so future barriers are easier to diagnose.

The capture pipeline has two stages:

1. `tc-win-multitest`
   - produces the binary trace format
2. `tc-win-pyconv`
   - converts the binary trace into the final `.h5`

The implementation should therefore also be split in two parts:

1. add new binary records and payloads in `tc-win-multitest`
2. teach `tc-win-pyconv` how to decode them and store them into stable `.h5` paths

The goal is not replay. The goal is semantic diagnosis of why guest execution chose one syscall path instead of another.

## Current Motivation

The current live/reference barrier is:

- reference:
  - `#67 = NtCreateEvent(72)`
  - `#68 = NtAllocateVirtualMemory(24)`
- live:
  - `#67 = NtCreateEvent(72)`
  - `#68 = NtCreateWaitCompletionPacket(210)`

We already know:

- the reference `NtAllocateVirtualMemory` helper exists in guest `ntdll` at `0x1800a04fe -> 0x1800a0503`
- the live wait-packet helper path exists at `0x1800f74c9 -> 0x18006e7e0 -> 0x18006e89a`
- `tc-winrun-nc` eventually reaches the same `0x1800a0503` path later

So what is missing is not the syscall stub itself. What is missing is the earlier guest decision context and the object/heap state that caused the guest to choose the wrong helper chain first.

That is why the new capture needs to focus on:

- caller chains
- branch decisions
- heap-private transitions with writer RIPs
- object creation/mutation
- handle identity
- helper-owned allocation context

## Implementation Strategy

Implement this in phases.

### Phase 1

Add the minimum data needed to diagnose helper-path divergence:

- decision call stacks
- decision branch log
- heap field transitions with writer RIP
- helper chains
- object instance and object field events

### Phase 2

Add broader state useful for future barriers:

- full handle-state tables
- loader write provenance
- recognized structure tables
- focused barrier views

### Phase 3

Add convenience and normalization:

- module ID table
- string ID table
- hotspot summary tables

## Part A: `tc-win-multitest` Binary Creator Changes

This section defines what the binary producer should emit.

### A1. Add New Record Families

Add new binary record families instead of overloading old ones.

Suggested families:

- `DECISION_CALL_STACK`
- `DECISION_BRANCH`
- `DECISION_RIP_WINDOW`
- `HEAP_SNAPSHOT_FIELD`
- `HEAP_FIELD_EVENT`
- `HEAP_WRITE_EVENT`
- `OBJECT_INSTANCE`
- `OBJECT_FIELD_EVENT`
- `HANDLE_STATE`
- `HANDLE_EVENT`
- `LOADER_STATE`
- `LOADER_WRITE_EVENT`
- `HELPER_CHAIN`
- `HELPER_ALLOC_CONTEXT`
- `POINTER_SEMANTIC`
- `RECOGNIZED_STRUCTURE`
- `WRITE_PROVENANCE`
- `DECISION_HOTSPOT`
- `BARRIER_FOCUS_LINK`

Every record should carry:

- `pid`
- `tid`
- `boundary_index`
- `step_index` when applicable
- `rip`
- `module base` or `module-relative offset`
- record-specific payload

### A2. Add Stable IDs in the Binary Format

The binary format should carry stable IDs where possible so the Python converter does not have to guess identity later.

Add:

- `module_id`
- `string_id`
- `object_id`
- `structure_id`
- `call_stack_id`
- `helper_chain_id`

If deduplication is expensive, it is acceptable for `tc-win-multitest` to emit raw rows first and let `tc-win-pyconv` normalize them later, but at minimum the binary must preserve enough information to build stable IDs reliably.

### A3. Capture Decision Call Stacks

At every syscall boundary, emit:

- call stack at syscall entry
- call stack at syscall exit
- at least 16 frames when unwind succeeds

Each frame should contain:

- `boundary_index`
- `phase`
  - `entry`
  - `exit`
- `frame_index`
- `rip`
- `rsp`
- `rbp`
- `module base`
- `module-relative offset`
- unwind success/failure status

This should be emitted as one record per frame.

### A4. Capture Decision Branch Windows

For the final 32 conditional branches before each syscall, emit:

- branch RIP
- fallthrough target
- taken target
- taken/not-taken result
- any operand snapshot that is cheap to preserve
- branch order relative to syscall

Also emit:

- the previous 16 retired RIPs before syscall
- the next 16 retired RIPs after syscall return, until the next syscall or stop

This is crucial for understanding why the guest entered one helper chain instead of another.

### A5. Capture Heap Field Snapshots and Heap Field Events

For any boundary where the process heap is available, emit structured heap fields instead of only relying on raw blobs.

At minimum capture offsets:

- `0x70`
- `0x78`
- `0x88`
- `0x90`
- `0x150`
- `0x158`
- `0x188`
- `0x240`
- `0x288`
- `0x2f8`
- `0x320`
- `0x328`
- `0x728`
- `0x750`
- `0x758`

Also capture the full `0x0..0x800` range as structured fields when feasible.

For heap transitions between syscalls, emit `HEAP_FIELD_EVENT` whenever tracked fields change, with:

- `heap_base`
- `field_offset`
- `old_value`
- `new_value`
- `writer_rip`
- `writer_module`
- `writer_module_offset`
- `call_stack_id`

This is more valuable than only taking another heap blob snapshot.

### A6. Capture Heap Write Provenance

For every between-syscall heap write:

- destination address
- write size
- before blob ID
- after blob ID
- writer RIP
- writer module
- writer module offset
- write source kind
  - guest instruction
  - syscall side effect
  - loader
  - exception
  - callback

This is especially important for the late heap-head mutations that currently happen before the wrong wait-packet path.

### A7. Capture Object Birth and Mutation

Whenever guest code allocates or initializes a meaningful object, emit `OBJECT_INSTANCE`.

Target object kinds:

- event
- section
- timer2
- wait completion packet
- worker factory
- io completion
- ALPC port
- threadpool/wait/callback objects if identifiable
- heap-private helper objects if identifiable

For each object instance capture:

- `object_id`
- `object_kind`
- `guest_address`
- `creator_rip`
- `creator_module_offset`
- `creator_call_stack_id`
- `related_handle`
- initial blob ID

For later mutations, emit `OBJECT_FIELD_EVENT` with:

- `object_id`
- `field_offset`
- `old_value`
- `new_value`
- `writer_rip`
- `writer_module_offset`
- `call_stack_id`

### A8. Capture Handle Identity

At each boundary, emit the logical handle state:

- handle value
- object ID
- object kind
- granted access
- attributes

Also emit handle events:

- create
- duplicate
- close
- refcount transitions if visible

This matters because some later helper choices may depend on object identity or whether a handle/object pair was initialized in the same way as the reference run.

### A9. Capture Loader/PEB/TEB Private Writes

Emit structured write events for writes to:

- PEB
- TEB
- PEB_LDR_DATA
- LDR_DATA_TABLE_ENTRY
- loader-private `ntdll` globals

These should include:

- target kind
- target address
- before/after blobs
- writer RIP
- writer module offset
- call stack ID

### A10. Capture Helper Chains

Whenever guest code enters a helper that later causes a key syscall, emit the helper chain:

- immediate helper caller
- parent helper
- grandparent helper
- up to 8 levels deep

Prioritize helpers that lead to:

- `NtAllocateVirtualMemory`
- `NtCreateWaitCompletionPacket`
- `NtAssociateWaitCompletionPacket`
- `NtCreateWorkerFactory`
- `NtCreateTimer2`
- `NtSetWnfProcessNotificationEvent`
- `NtSubscribeWnfStateChange`
- `NtAlpcConnectPort`

### A11. Capture Helper Allocation Context

When a helper is about to allocate or initialize an object, emit:

- helper RIP
- helper arguments
- related heap base
- related object IDs
- key pointers followed by the helper
- pointee blob IDs if captured

This is one of the most important additions for the current barrier.

### A12. Capture Pointer Semantics

For followed pointers, emit semantic rows, not only raw pointer blobs.

Each pointer row should include:

- source kind
  - register
  - stack slot
  - object field
  - heap field
- source address if applicable
- source RIP
- pointer value
- region base
- region size
- classification
  - heap-private
  - object
  - loader
  - stack
  - module-private
  - unknown
- object ID / structure ID if known
- blob ID

### A13. Add Current Barrier Focus Records

Add a focused barrier mode that emits cross-reference records around important boundary ranges.

For the current EasyGUI barrier, focus at least on:

- boundary `67`
- boundary `68`

Emit records that tag:

- helper chain rows relevant to that barrier
- object reads near that barrier
- heap transitions near that barrier
- focused blobs for:
  - `rbx` object from `0x18006e7e0`
  - `rbx+0x90`
  - `rbx+0x170`
  - `rdi` if non-null
  - heap nodes around:
    - `+0x1d30`
    - `+0x1d90`
    - `+0x1e50`
    - `+0x1ed0`
    - `+0x1f10`
    - `+0x2060`

This barrier-focus tagging should stay generic enough to support future ranges, not only 67/68.

## Part B: `tc-win-pyconv` Python Converter Changes

This section defines how the Python converter should materialize the new binary data into `.h5`.

### B1. Add New Run-Local Groups

All new diagnostic data should be stored under:

- `/runs/run_XXX/...`

Do not place any of this under:

- `/replay/*`

Create these groups when the corresponding records exist:

- `/runs/run_XXX/decision_call_stacks`
- `/runs/run_XXX/decision_branches`
- `/runs/run_XXX/decision_rip_windows`
- `/runs/run_XXX/heap_snapshots`
- `/runs/run_XXX/heap_field_events`
- `/runs/run_XXX/heap_write_events`
- `/runs/run_XXX/object_instances`
- `/runs/run_XXX/object_field_events`
- `/runs/run_XXX/handle_state`
- `/runs/run_XXX/handle_events`
- `/runs/run_XXX/loader_state`
- `/runs/run_XXX/loader_write_events`
- `/runs/run_XXX/helper_chains`
- `/runs/run_XXX/helper_alloc_context`
- `/runs/run_XXX/pointer_semantics`
- `/runs/run_XXX/recognized_structures`
- `/runs/run_XXX/write_provenance`
- `/runs/run_XXX/decision_hotspots`
- `/runs/run_XXX/barrier_focus`
- `/runs/run_XXX/module_ids`
- `/runs/run_XXX/string_ids`

### B2. Normalize Modules and Strings

If `tc-win-multitest` does not already provide stable IDs, `tc-win-pyconv` should build them.

Store module normalization in:

- `/runs/run_XXX/module_ids/module_id`
- `/runs/run_XXX/module_ids/path_string_id`
- `/runs/run_XXX/module_ids/base`
- `/runs/run_XXX/module_ids/size`

Store string normalization in:

- `/runs/run_XXX/string_ids/string_id`
- `/runs/run_XXX/string_ids/value`

### B3. Materialize Decision Call Stacks

Write these datasets:

- `/runs/run_XXX/decision_call_stacks/boundary_index`
- `/runs/run_XXX/decision_call_stacks/phase`
- `/runs/run_XXX/decision_call_stacks/frame_index`
- `/runs/run_XXX/decision_call_stacks/rip`
- `/runs/run_XXX/decision_call_stacks/module_id`
- `/runs/run_XXX/decision_call_stacks/module_offset`
- `/runs/run_XXX/decision_call_stacks/rsp`
- `/runs/run_XXX/decision_call_stacks/rbp`
- `/runs/run_XXX/decision_call_stacks/unwind_status`

Prefer integer datasets plus ID indirection over repeated strings.

### B4. Materialize Decision Branches

Write:

- `/runs/run_XXX/decision_branches/boundary_index`
- `/runs/run_XXX/decision_branches/order_from_syscall`
- `/runs/run_XXX/decision_branches/rip`
- `/runs/run_XXX/decision_branches/module_id`
- `/runs/run_XXX/decision_branches/module_offset`
- `/runs/run_XXX/decision_branches/fallthrough_target`
- `/runs/run_XXX/decision_branches/taken_target`
- `/runs/run_XXX/decision_branches/was_taken`
- `/runs/run_XXX/decision_branches/operand_blob_id`
- `/runs/run_XXX/decision_branches/call_stack_id`

And the RIP windows:

- `/runs/run_XXX/decision_rip_windows/boundary_index`
- `/runs/run_XXX/decision_rip_windows/phase`
- `/runs/run_XXX/decision_rip_windows/order_index`
- `/runs/run_XXX/decision_rip_windows/rip`
- `/runs/run_XXX/decision_rip_windows/module_id`
- `/runs/run_XXX/decision_rip_windows/module_offset`

### B5. Materialize Heap Snapshots

Write:

- `/runs/run_XXX/heap_snapshots/boundary_index`
- `/runs/run_XXX/heap_snapshots/phase`
- `/runs/run_XXX/heap_snapshots/heap_base`
- `/runs/run_XXX/heap_snapshots/heap_region_size`
- `/runs/run_XXX/heap_snapshots/field_offset`
- `/runs/run_XXX/heap_snapshots/value`
- `/runs/run_XXX/heap_snapshots/value_kind`
- `/runs/run_XXX/heap_snapshots/target_structure_id`
- `/runs/run_XXX/heap_snapshots/classification`

### B6. Materialize Heap Field Events

Write:

- `/runs/run_XXX/heap_field_events/boundary_index`
- `/runs/run_XXX/heap_field_events/step_index`
- `/runs/run_XXX/heap_field_events/heap_base`
- `/runs/run_XXX/heap_field_events/field_offset`
- `/runs/run_XXX/heap_field_events/old_value`
- `/runs/run_XXX/heap_field_events/new_value`
- `/runs/run_XXX/heap_field_events/writer_rip`
- `/runs/run_XXX/heap_field_events/writer_module_id`
- `/runs/run_XXX/heap_field_events/writer_module_offset`
- `/runs/run_XXX/heap_field_events/call_stack_id`

### B7. Materialize Heap Write Events

Write:

- `/runs/run_XXX/heap_write_events/boundary_index`
- `/runs/run_XXX/heap_write_events/step_index`
- `/runs/run_XXX/heap_write_events/destination_address`
- `/runs/run_XXX/heap_write_events/size`
- `/runs/run_XXX/heap_write_events/before_blob_id`
- `/runs/run_XXX/heap_write_events/after_blob_id`
- `/runs/run_XXX/heap_write_events/writer_rip`
- `/runs/run_XXX/heap_write_events/writer_module_id`
- `/runs/run_XXX/heap_write_events/writer_module_offset`
- `/runs/run_XXX/heap_write_events/write_source_kind`
- `/runs/run_XXX/heap_write_events/target_structure_id`

### B8. Materialize Object Tables

Object instances:

- `/runs/run_XXX/object_instances/object_id`
- `/runs/run_XXX/object_instances/object_kind`
- `/runs/run_XXX/object_instances/first_boundary_index`
- `/runs/run_XXX/object_instances/creator_rip`
- `/runs/run_XXX/object_instances/creator_module_id`
- `/runs/run_XXX/object_instances/creator_module_offset`
- `/runs/run_XXX/object_instances/creator_call_stack_id`
- `/runs/run_XXX/object_instances/guest_address`
- `/runs/run_XXX/object_instances/handle_value`
- `/runs/run_XXX/object_instances/parent_object_id`
- `/runs/run_XXX/object_instances/backing_heap_base`
- `/runs/run_XXX/object_instances/initial_blob_id`

Object field events:

- `/runs/run_XXX/object_field_events/object_id`
- `/runs/run_XXX/object_field_events/boundary_index`
- `/runs/run_XXX/object_field_events/step_index`
- `/runs/run_XXX/object_field_events/field_offset`
- `/runs/run_XXX/object_field_events/old_value`
- `/runs/run_XXX/object_field_events/new_value`
- `/runs/run_XXX/object_field_events/writer_rip`
- `/runs/run_XXX/object_field_events/writer_module_id`
- `/runs/run_XXX/object_field_events/writer_module_offset`
- `/runs/run_XXX/object_field_events/call_stack_id`

### B9. Materialize Handle Tables

Per-boundary handle state:

- `/runs/run_XXX/handle_state/boundary_index`
- `/runs/run_XXX/handle_state/handle_value`
- `/runs/run_XXX/handle_state/object_id`
- `/runs/run_XXX/handle_state/object_kind`
- `/runs/run_XXX/handle_state/granted_access`
- `/runs/run_XXX/handle_state/handle_attributes`
- `/runs/run_XXX/handle_state/creator_syscall_index`
- `/runs/run_XXX/handle_state/creator_rip`

Handle events:

- `/runs/run_XXX/handle_events/boundary_index`
- `/runs/run_XXX/handle_events/step_index`
- `/runs/run_XXX/handle_events/handle_value`
- `/runs/run_XXX/handle_events/event_kind`
- `/runs/run_XXX/handle_events/object_id`
- `/runs/run_XXX/handle_events/rip`

### B10. Materialize Loader State

Loader state:

- `/runs/run_XXX/loader_state/boundary_index`
- `/runs/run_XXX/loader_state/module_id`
- `/runs/run_XXX/loader_state/base`
- `/runs/run_XXX/loader_state/size`
- `/runs/run_XXX/loader_state/load_count`
- `/runs/run_XXX/loader_state/flags`
- `/runs/run_XXX/loader_state/ldr_entry_blob_id`

Loader write events:

- `/runs/run_XXX/loader_write_events/boundary_index`
- `/runs/run_XXX/loader_write_events/step_index`
- `/runs/run_XXX/loader_write_events/target_kind`
- `/runs/run_XXX/loader_write_events/target_address`
- `/runs/run_XXX/loader_write_events/size`
- `/runs/run_XXX/loader_write_events/before_blob_id`
- `/runs/run_XXX/loader_write_events/after_blob_id`
- `/runs/run_XXX/loader_write_events/writer_rip`
- `/runs/run_XXX/loader_write_events/writer_module_id`
- `/runs/run_XXX/loader_write_events/writer_module_offset`
- `/runs/run_XXX/loader_write_events/call_stack_id`

### B11. Materialize Helper Chains

Helper chains:

- `/runs/run_XXX/helper_chains/boundary_index`
- `/runs/run_XXX/helper_chains/syscall_index`
- `/runs/run_XXX/helper_chains/helper_chain_id`
- `/runs/run_XXX/helper_chains/depth`
- `/runs/run_XXX/helper_chains/rip`
- `/runs/run_XXX/helper_chains/module_id`
- `/runs/run_XXX/helper_chains/module_offset`

Helper allocation context:

- `/runs/run_XXX/helper_alloc_context/boundary_index`
- `/runs/run_XXX/helper_alloc_context/helper_chain_id`
- `/runs/run_XXX/helper_alloc_context/helper_rip`
- `/runs/run_XXX/helper_alloc_context/helper_module_id`
- `/runs/run_XXX/helper_alloc_context/helper_module_offset`
- `/runs/run_XXX/helper_alloc_context/arg_index`
- `/runs/run_XXX/helper_alloc_context/arg_name`
- `/runs/run_XXX/helper_alloc_context/raw_value`
- `/runs/run_XXX/helper_alloc_context/pointee_blob_id`
- `/runs/run_XXX/helper_alloc_context/related_object_id`
- `/runs/run_XXX/helper_alloc_context/related_heap_base`

### B12. Materialize Pointer Semantics

Write:

- `/runs/run_XXX/pointer_semantics/boundary_index`
- `/runs/run_XXX/pointer_semantics/step_index`
- `/runs/run_XXX/pointer_semantics/source_kind`
- `/runs/run_XXX/pointer_semantics/source_address`
- `/runs/run_XXX/pointer_semantics/source_rip`
- `/runs/run_XXX/pointer_semantics/pointer_value`
- `/runs/run_XXX/pointer_semantics/region_base`
- `/runs/run_XXX/pointer_semantics/region_size`
- `/runs/run_XXX/pointer_semantics/classification`
- `/runs/run_XXX/pointer_semantics/object_id`
- `/runs/run_XXX/pointer_semantics/structure_id`
- `/runs/run_XXX/pointer_semantics/blob_id`

Recognized structures:

- `/runs/run_XXX/recognized_structures/structure_id`
- `/runs/run_XXX/recognized_structures/structure_kind`
- `/runs/run_XXX/recognized_structures/base_address`
- `/runs/run_XXX/recognized_structures/owner_object_id`
- `/runs/run_XXX/recognized_structures/owner_heap_base`
- `/runs/run_XXX/recognized_structures/first_boundary_index`

### B13. Materialize Write Provenance

Write:

- `/runs/run_XXX/write_provenance/boundary_index`
- `/runs/run_XXX/write_provenance/step_index`
- `/runs/run_XXX/write_provenance/destination_address`
- `/runs/run_XXX/write_provenance/size`
- `/runs/run_XXX/write_provenance/before_blob_id`
- `/runs/run_XXX/write_provenance/after_blob_id`
- `/runs/run_XXX/write_provenance/writer_rip`
- `/runs/run_XXX/write_provenance/writer_module_id`
- `/runs/run_XXX/write_provenance/writer_module_offset`
- `/runs/run_XXX/write_provenance/write_source_kind`
- `/runs/run_XXX/write_provenance/helper_chain_id`

### B14. Materialize Decision Hotspots

Write:

- `/runs/run_XXX/decision_hotspots/boundary_index`
- `/runs/run_XXX/decision_hotspots/hotspot_kind`
- `/runs/run_XXX/decision_hotspots/primary_rip`
- `/runs/run_XXX/decision_hotspots/module_id`
- `/runs/run_XXX/decision_hotspots/module_offset`
- `/runs/run_XXX/decision_hotspots/related_heap_base`
- `/runs/run_XXX/decision_hotspots/related_object_id`
- `/runs/run_XXX/decision_hotspots/summary_string_id`

### B15. Materialize Barrier-Focus Views

Create:

- `/runs/run_XXX/barrier_focus/easygui_67_68/helper_chains/*`
- `/runs/run_XXX/barrier_focus/easygui_67_68/object_reads/*`
- `/runs/run_XXX/barrier_focus/easygui_67_68/heap_transitions/*`
- `/runs/run_XXX/barrier_focus/easygui_67_68/focused_blobs/*`

Suggested datasets:

Helper chains:

- `path_kind`
- `depth`
- `rip`
- `module_id`
- `module_offset`

Object reads:

- `rip`
- `base_address`
- `object_id`
- `field_offset`
- `value`
- `classification`

Heap transitions:

- `rip`
- `field_offset`
- `old_value`
- `new_value`
- `call_stack_id`

Focused blobs:

- `label_string_id`
- `address`
- `blob_id`
- `related_object_id`
- `related_heap_base`

This barrier-focus layout should become a generic mechanism later, but starting with `easygui_67_68` is fine.

## Recommended Implementation Order

### Step 1: Binary producer minimum

Implement in `tc-win-multitest`:

- `DECISION_CALL_STACK`
- `DECISION_BRANCH`
- `HELPER_CHAIN`
- `HEAP_FIELD_EVENT`
- `OBJECT_INSTANCE`
- `OBJECT_FIELD_EVENT`

### Step 2: Python converter minimum

Implement in `tc-win-pyconv`:

- `/decision_call_stacks`
- `/decision_branches`
- `/helper_chains`
- `/heap_field_events`
- `/object_instances`
- `/object_field_events`

### Step 3: Binary producer post-barrier details

Add:

- `HELPER_ALLOC_CONTEXT`
- `HEAP_WRITE_EVENT`
- `POINTER_SEMANTIC`
- `BARRIER_FOCUS_LINK`

### Step 4: Python converter post-barrier details

Add:

- `/helper_alloc_context`
- `/heap_write_events`
- `/pointer_semantics`
- `/barrier_focus/easygui_67_68/*`

### Step 5: Broader runtime tables

Implement:

- handles
- loader writes
- recognized structures
- write provenance
- hotspot summaries

## Success Criteria

This work is successful if the resulting `.h5` lets us answer all of the following without guesswork:

1. What exact guest helper chain led to the syscall that actually happened?
2. What branch decisions selected that chain?
3. What heap-private fields changed immediately before that decision?
4. Which guest RIP wrote those fields?
5. What object(s) were created or mutated before the syscall?
6. Which handle/object identities were visible at that moment?
7. What did the reference run have at the same semantic point?

## Non-Goals

- Do not optimize this around replay.
- Do not add data whose only purpose is “reconstruct bytes and continue”.
- Do not hide semantic state only inside blobs when a structured table is practical.

The point is to make divergence diagnosis concrete enough that `tc-winrun-nc` can implement the real subsystem behavior instead of guessing from raw snapshots.