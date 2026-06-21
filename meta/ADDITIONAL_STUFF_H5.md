# H5 Requirements For tc-winrun

This document defines what the H5 trace must contain for `tc-winrun` to become a real H5-driven guest runtime.

The target runtime behavior is:

1. load `EasyGUI.exe` and DLLs from `winroot`
2. enter the EXE for real
3. execute guest code forward
4. intercept syscalls live
5. apply syscall results from the H5 in strict order
6. once ordered matching breaks, fall back to the latest same-syscall contract

The current H5 is useful, but still incomplete for fully driving live guest execution.

## Why More H5 Detail Is Needed

`tc-winrun` can already:

- normalize syscall order
- map the EXE and core DLLs
- build guest memory regions
- bootstrap a guest thread
- execute the first guest instructions until the first external boundary

What it cannot do yet with full fidelity is:

- reseed live guest state after each syscall boundary using exact Windows bytes
- translate every syscall-entry RIP into a reliable live runtime continuation
- preserve exact pointer/stack/object state well enough to keep the guest on the Windows path

The biggest missing category is:

- actual bytes for blobs, pointees, stack effects, and memory writes

## Section 1: Minimum Data Needed To Translate Windows Syscall-Entry RIPs

For each syscall row, the H5 should contain:

- exact syscall-entry `RIP`
- exact syscall-return `RIP`
- module identity for the syscall-entry RIP
- module base for that RIP at that moment
- thread id
- full register state before syscall
- full register state after syscall
- stack pointer before syscall
- stack pointer after syscall
- enough stack bytes at syscall entry to reconstruct the live call boundary

Why this matters:

- a syscall number alone is not enough
- multiple DLLs can issue the same syscall number
- the return path after the syscall depends on exact caller state

## Section 2: Required Module / Loader Metadata

The H5 should include a time-aware module snapshot, not just a flat module list.

Required fields:

- module path
- module base
- module size
- load order / load timestamp relative to the run
- unload point, if any
- per-thread module visibility if capture is not process-global

Why this matters:

- `tc-winrun` must translate live guest addresses back to the same module family Windows used
- loader state changes over startup
- some boundaries are only interpretable if the module set at that moment is known

## Section 3: Required Register / Context Metadata

For each syscall:

- full general-purpose register set before
- full general-purpose register set after
- flags before
- flags after
- optional XMM state if observed startup needs it

At minimum:

- `RAX`
- `RBX`
- `RCX`
- `RDX`
- `RSI`
- `RDI`
- `RBP`
- `RSP`
- `R8` through `R15`
- `RIP`
- `RFLAGS`

Why this matters:

- the runtime has to restore the same register contract Windows used
- later guest control flow depends on the exact post-syscall register state

## Section 4: Required Stack Data

For each syscall:

- full stack bytes at entry for a useful window around `RSP`
- full stack bytes after return for the same window
- stable blob ids for those stack captures
- direct raw blob bytes, not just blob references

Recommended:

- at least `0x200` to `0x800` bytes around `RSP`

Why this matters:

- many startup boundaries are stack-driven
- return addresses, output slots, and transient records live there
- without exact stack bytes, `tc-winrun` cannot reseed live guest state faithfully

## Section 5: Required Blob / Pointee Data

The H5 must contain the actual raw bytes for all referenced blob ids.

Required:

- `/blob_bytes` or equivalent
- a stable mapping from blob id to raw byte payload

For each pointer argument:

- pointer value before syscall
- pointee blob before syscall
- pointer value after syscall
- pointee blob after syscall

Why this matters:

- the runtime needs the actual contents, not just “there was a blob”
- many outputs are structured buffers that must be copied into live guest memory

## Section 6: Required Memory Effect Data

For each syscall, memory effects should include:

- destination base address
- size
- actual bytes written
- protection before
- protection after
- allocation type / mapping type if relevant
- whether the write is partial or full-region

The current style of summary-only effects is not enough by itself.

Why this matters:

- region/protection summaries tell us where change happened
- they do not tell us what bytes must be written into live guest memory

## Section 7: Required Handle / Object Continuity

For each syscall that creates, returns, consumes, duplicates, or closes an object:

- returned handle value
- stable object identity
- object type
- semantic label if known
- lifetime transitions across later syscalls

Useful additions:

- per-call handle table snapshot
- mapping from handle to stable object record

Why this matters:

- ordered H5-driven execution needs object continuity
- later syscalls must see the same handle/object relationships Windows saw

## Section 8: Required Thread Timeline

The H5 should record:

- thread creation
- thread exit
- thread id -> context continuity
- which thread issued each syscall
- syscall sequence per thread

Why this matters:

- Windows startup can switch between threads
- “next syscall in order” only makes sense if thread context is still reconstructible

## Section 9: Required PEB / TEB / Loader-State Snapshots

For startup runs, the H5 should capture important process/thread state when touched:

- `PEB`
- `TEB`
- loader lists
- process parameters
- selected `ntdll` / `user32` startup globals if read or written

This does not need to be global dumps every syscall.
It does need to exist when those structures materially affect control flow.

Why this matters:

- many pre-`user32` and pre-`win32u` divergences are not “syscall missing” issues
- they come from wrong runtime-side process state

## Section 10: Required Callback / Transition Metadata

The trace should capture not just syscalls, but important non-syscall execution transitions when possible.

Examples:

- callback entry
- loader callback
- exception dispatch transitions
- APC-like transitions if observed
- key DLL init boundaries

Why this matters:

- guest execution can diverge without a syscall happening first
- syscall-only traces can miss the reason live execution left the Windows path

## Section 11: Required GUI / Paint / GDI Data

For accurate `NtUser*` and painting reconstruction, the H5 should include:

- exact text buffer bytes for `ExtTextOutW`
- exact DIB / bitmap source bytes
- exact brush / pen / font object metadata if represented by handles or pointed-to state
- HDC-related state when `BeginPaint` / `EndPaint` occur
- any stack or pointee data required to recover drawing arguments

Why this matters:

- otherwise rendering must fall back to inference
- inference is acceptable for diagnostics, not for faithful reconstruction

## Section 12: Minimum H5 Needed For Stages 7-12

To fully implement Stages 7-12 in `tc-winrun`, the H5 must provide:

1. exact syscall order
2. exact before/after registers
3. exact before/after stack bytes
4. exact before/after pointee bytes
5. exact memory writes applied by each syscall
6. handle/object continuity
7. time-aware module snapshots
8. thread timeline
9. enough startup-global state to preserve control flow
10. enough GUI/GDI bytes for accurate later rendering

Without those, the runtime can still be built, but live guest state will drift earlier.

## Section 13: What Is Needed Specifically For Ordered Syscall Application

To run the EXE and apply the syscalls from the H5 in order, each syscall row must be able to answer:

- what syscall happened?
- what was the exact live state at entry?
- what exact bytes changed in memory?
- what exact registers changed on return?
- what handles or objects changed identity or state?
- what stack slots changed?

That means each row needs:

- syscall name/number
- call id / sequence index
- full before registers
- full after registers
- raw return value / status
- stack bytes before
- stack bytes after
- pointee/blob bytes before
- pointee/blob bytes after
- memory write bytes
- handle/object updates

## Section 14: Recommended Additions For Reliability

These are not strictly minimum, but they would make the runtime much more reliable:

- one “reference run” marked as canonical for `EasyGUI.exe`
- explicit per-call `module+offset` for entry and return sites
- explicit call-site classification:
  - main startup path
  - worker thread
  - paint path
  - exception path
- checksums for blobs and stack captures
- capture of unresolved/forwarded import outcomes

## Section 15: Practical Gap In The Current H5

The biggest concrete gap in the current `easygui_100_10000.h5` for full runtime driving is:

- missing raw blob bytes / pointee bytes / stack bytes needed to reseed live guest memory exactly

Everything else becomes much easier once those bytes exist.

## Section 16: Priority Order For Improving The H5

If only a few additions can be made first, prioritize them in this order:

1. raw blob bytes
2. stack bytes before/after each syscall
3. actual memory write bytes
4. time-aware module snapshots
5. handle/object continuity snapshots
6. thread timeline
7. GUI/GDI text/bitmap bytes
8. selected PEB/TEB/loader-state captures

## Section 17: Definition Of “Enough H5” For tc-winrun

The H5 is “enough” when `tc-winrun` can:

1. execute from EXE entrypoint
2. stop at a live syscall boundary
3. match the next H5 row
4. apply exact Windows post-syscall state
5. continue to the next boundary
6. stay on the same major control-flow path Windows took

Until that happens, the missing H5 fields are still blocking full fidelity.