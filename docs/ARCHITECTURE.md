# Architecture

Loki 0.3.0 is a persistent x64 Mythic agent. The payload is a
GUI-subsystem Windows executable built with MinGW-w64 and the official Mythic
`http` C2 profile. The translator carries a compact binary protocol over the
profile's AES/HMAC envelope.

## High-level flow

```mermaid
flowchart LR
    UI[Mythic operator] --> PT[Payload service]
    PT --> TX[Protocol v4 translator]
    TX --> C2[Official HTTP C2 profile]
    C2 --> MAIN[Persistent WinMain loop]
    MAIN --> SAFE[Marker and expiry gate]
    MAIN --> SESSION[Check-in and task codec]
    SESSION --> REG[Static command table]
    REG --> PROBE[environment_probe]
    REG --> XFER[download / upload]
    REG --> SC[shellcode_execute]
    REG --> PER[persist]
    REG --> EXE[exec]
    MAIN --> MASK[APC image sleep mask]
```

## Module boundaries

| Module | Responsibility |
|---|---|
| `main.c` | Initialization, safety gate, check-in, poll loop, reconnect, jitter, dormant loop |
| `session.c` | Check-in/task framing; parses up to eight tasks |
| `protocol.c` | Portable frame and primitive codec |
| `command.c` | Static command table, dispatch, generic result, probe |
| `command_transfer.c` | Streaming download/upload commands |
| `chunk.c` | Shared Mythic file-chunk fetch |
| `transfer.c` | Basename policy, canonical path checks, file operations, audit |
| `shellcode.c` | Chunked shellcode fetch, SHA-256 verification, execution call |
| `shellcode_exec.c` | RW→RX allocation and in-process thread execution |
| `exec.c` | No-window `CreateProcessW`, merged pipe, reader thread, timeout, UTF-8 output |
| `command_exec.c` | Exec output chunks and terminal exit-code result |
| `persist.c` | Automatic HKCU Run ensure plus install/remove command |
| `sleep_mask.c` + `sleep_mask_stub.S` | Image-section encryption, RX stub, APC worker, masked Sleep |
| `transport_winhttp.c` | Reusable WinHTTP session and wire buffers |
| `crypto.c`, `sha256.c`, `identity.c`, `safety.c` | CNG, hashing, identity, marker/expiry |

`main.c` contains no command-specific branch. Adding a command requires a
table entry, a task encoding/decoding path, a Python command class, and a test.

## Persistent loop

The agent checks in once, then polls in a loop. Each task request advertises
`LOKI_MAX_TASKS` (8); the translator returns zero to eight tasks. The agent
executes every task in order, sends one terminal result for each, then sleeps.
A transport or result-ack failure tears down the WinHTTP session, sleeps, and
reconnects with a fresh check-in. A marker or expiry failure destroys the
transport and enters the dormant loop.

The main task loop is cooperative and single-threaded. A shellcode task waits
for its thread to return, so the sleep mask is not applied while arbitrary code
is running. The sleep path creates one suspended worker thread per sleep cycle
for APC delivery; it is joined before the main loop continues. Commands that need many chunks (file transfer and shellcode fetch)
reuse the same `chunk.c` request path.

## Safety gate

`loki_safety_validate` checks:

- the compiled build time is in the past;
- the compiled expiry time has not passed;
- the marker file exists, is readable, and contains the build-specific token.

At startup the agent validates the gate before any network request. If it
fails, the agent never exits into a plain sleep: it enters the masked dormant
loop and rechecks periodically. This preserves the `autorun` process while
making no C2 traffic.

## File transfer

The transfer root is selected at payload build time through the
`transfer_root` build parameter and compiled into the payload. A command
supplies only a basename. The agent rejects separators, drive qualifiers, alternate streams,
wildcards, control characters, reserved device names, `.`/`..`, and trailing
spaces or dots. It then opens the root with `FILE_FLAG_OPEN_REPARSE_POINT`,
resolves the final path, and verifies that the target is a regular, single-link
child of the canonical root. Downloads stream until EOF; uploads use a private
temporary file, SHA-256 verification, flush, and `MoveFileExW` without
replacement. There is no fixed byte ceiling; the protocol's UINT32 chunk count
is the practical limit (about 279 TB at 65,000-byte chunks).

The optional JSONL audit remains in the configured transfer root. It records task
id, operation, basename, status, byte count, SHA-256, and numeric error code.

## Shellcode execution

`shellcode_execute` carries a Mythic file id, byte count, and SHA-256 in the
task. The agent fetches the file through the shared chunk path, hashes the
assembled buffer, allocates RW memory, copies the blob, changes the allocation
to RX, flushes the instruction cache, and runs it with `CreateThread` and
`WaitForSingleObject(INFINITE)`. It does not create RWX memory, does not write
to another process, and does not parse PE/COFF metadata.

Arbitrary shellcode can call any Windows API available to the agent token, can
exit the process, or can hang. The result reports the thread exit code when the
thread returns. A thread that does not return prevents further tasking and the
sleep mask.

## Native exec

`exec` carries a program string, an optional flags string, a command string, a
timeout, and an output cap. The program can be `cmd.exe`, `powershell.exe`,
`pwsh.exe`, or an absolute executable path. Bare names are resolved with
`SearchPathW`; an explicit path is used as supplied.

`exec.c` builds a child command line and launches it with:

- `CREATE_NO_WINDOW`;
- `STARTF_USESHOWWINDOW` + `SW_HIDE`;
- a merged stdout/stderr pipe;
- an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so only the pipe and `NUL`
  stdin are inherited;
- `CREATE_UNICODE_ENVIRONMENT`.

A reader thread drains the pipe into a bounded buffer while the command runs,
preventing pipe deadlock. The parent waits with the per-task timeout. On
timeout it terminates only the direct child, waits for the reader with a short
grace period, and returns `timed_out=true`. Output is decoded as UTF-8 when
valid, otherwise as the OEM code page, then re-encoded to UTF-8 for the C2.

The task result is terminal only after all output chunks have been
acknowledged. Each `EXEC_OUTPUT_REQUEST` carries task UUID, sequence, length,
and UTF-8 data; the translator renders it as `user_output` without marking the
task complete. The final `EXEC_RESULT_REQUEST` carries exit code, raw output
byte count, truncation, timeout, and agent error code. stdin is `NUL`, so
interactive console programs are not supported.

## Persistence

After the marker and compiled expiry gate succeeds, the agent calls
`loki_persist_ensure`. It reads the current executable path and ensures a
quoted `REG_SZ` value named `Loki` exists under:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

The helper compares the existing value with the current command and writes
only when it differs, so a normal restart does not rewrite the registry. This
is per-user, requires no elevation, and creates no service, scheduled task, or
WMI subscription. It runs at user logon, not before logon. `persist install`
is an idempotent manual trigger; `persist remove` deletes the value for the
current process lifetime.

## Sleep mask

`loki_sleep_mask_init` parses the loaded PE, records the header and every
loaded section with its intended protection, skips discardable/debug
sections, allocates a context and an RX stub, and copies the stub from the
image. `loki_sleep_masked` generates a random key, calls the stub, and clears
the key.

The stub performs, in a copied code page:

1. `VirtualProtect` each recorded range to RW;
2. initialize RC4 with the 32-byte key and discard the first 768 keystream
   bytes;
3. XOR each range with the resulting keystream;
4. `Sleep`;
5. reinitialize RC4 with the same key and drop 768 bytes;
6. XOR each range again;
7. restore each recorded protection.

The stub uses `VirtualProtect` and `Sleep` through function pointers stored in
the context. The context, stub, thread stack, heap, and WinHTTP handles are not
encrypted. The technique is memory obfuscation; it is not a cryptographic
boundary and not a claim of EDR/AV bypass.

`loki_sleep_masked` now uses a Foliage-inspired APC path: it creates a worker
thread suppressed with `CREATE_SUSPENDED`, queues one APC pointing at the RX
stub, and resumes the worker. The worker calls `SleepEx(INFINITE, TRUE)`; the
APC runs the encrypt/sleep/decrypt stub from memory outside the encrypted
image. The stub sets a `completed` field before returning, the worker signals
an event, and the main thread continues. The single APC is deliberate: the
stub is monolithic, and splitting it into a multi-APC chain would require a
second non-encrypted worker stub so the worker never executes encrypted image
code between APCs. Thread creation occurs once per sleep cycle.

## Dependencies

Runtime imports are Windows system libraries for process, filesystem, network,
identity, IP, CNG, registry, and security APIs. The Python payload service
pins `mythic-container==0.6.0`. There is no third-party C library, COFF loader,
Beacon API layer, or reflective loader.