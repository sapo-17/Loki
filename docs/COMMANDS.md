# Commands

Midra 1.0.0 exposes six native commands through a static table. None
is a BOF, a reflective PE, or a DLL plugin.

## Basename policy for transfer commands

`download` and `upload` accept one plain basename. The policy is shared
by the Python task layer and the Windows agent:

- 1–255 ASCII bytes;
- printable characters only;
- no `\`, `/`, `:`, `*`, `?`, `"`, `<`, `>`, or `|`;
- not `.` or `..`;
- no trailing space or dot;
- not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
  `LPT1`–`LPT9`, with or without an extension).

There is no extension restriction and no fixed size ceiling. Directories,
drive-qualified paths, alternate data streams, and Unicode names are rejected.
The directory is selected by the `transfer_root` build parameter; the default is
`C:\ProgramData\Midra\Transfer`. See [BUILD.md](BUILD.md).

## `environment_probe`

No parameters. Collects normalized, read-only hypervisor/resource indicators
and returns the existing 16-byte probe schema. It does not change system state.

## `download`

| Parameter | Type | Contract |
|---|---|---|
| `filename` | String | Basename in the configured transfer root |

Example:

```text
download quarterly-report.pdf
```

The agent opens a regular child of the canonical root, streams it in
65,000-byte chunks, hashes it with CNG SHA-256, and registers it with Mythic.
The terminal result contains operation, basename, byte count, SHA-256, status,
and numeric error code. A missing file, reparse point, hardlink, or path escape
fails closed.

## `upload`

| Parameter | Type | Contract |
|---|---|---|
| `file` | Mythic file | Content uploaded to Mythic first |
| `filename` | String | Destination basename in the configured transfer root |

Example:

```text
upload -file <Mythic file> -filename archive.tar.gz
```

The payload service reads the Mythic file, computes size and SHA-256, and the
agent fetches chunks through the same upload-chunk mechanism used by
`shellcode_execute`. Data is written to a private temporary file; the agent
verifies size and SHA-256, flushes, and renames without overwriting an existing
destination. No maximum byte count is enforced.

## `shellcode_execute`

| Parameter | Type | Contract |
|---|---|---|
| `file` | Mythic file | x64 position-independent shellcode |
| `size` | Number | Computed by the payload service |
| `sha256` | String | Computed by the payload service |

Example:

```text
shellcode_execute -file <Mythic file>
```

The agent fetches the blob in chunks, verifies SHA-256, allocates RW memory,
copies the bytes, changes the allocation to RX, flushes the instruction cache,
and invokes it on a new thread in the agent process. It waits for the thread
and reports the exit code. No RWX allocation, no remote-process injection, no
PE/COFF parsing.

Risks: arbitrary shellcode runs with the agent token; it can exit or hang the
process, corrupt memory, or create its own threads. Such effects are outside
the mask/sleep safety contract.

## `exec`

| Parameter | Type | Contract |
|---|---|---|
| `program` | String | `cmd.exe`, `powershell.exe`, `pwsh.exe`, or an absolute executable path; default `cmd.exe` |
| `flags` | String | Optional; empty selects the program default |
| `command` | String | Command or arguments appended after program and flags |
| `timeout_seconds` | Number | 1–3600; default 30 |
| `max_output_bytes` | Number | 1–16,777,216; default 4 MiB |

Examples:

```text
exec whoami
exec -program cmd.exe -command "ipconfig /all"
exec -program powershell.exe -command "Get-Process | Select-Object -First 5"
```

Default flags:

- `cmd.exe` / `cmd`: `/d /s /c`;
- `powershell.exe` / `pwsh.exe`: `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command`;
- any other program: empty.

A non-empty `flags` replaces the default. The agent launches the child with
`CreateProcessW`, `CREATE_NO_WINDOW`, `STARTF_USESHOWWINDOW`/`SW_HIDE`, a merged
stdout/stderr pipe, and an explicit inherited-handle list. stdin is `NUL`.
stdout and stderr share one pipe so output is ordered and the reader cannot
deadlock between two pipes.

Output is sent in `EXEC_OUTPUT_REQUEST` chunks (at most 60,000 UTF-8 bytes)
before the terminal `EXEC_RESULT_REQUEST`. The terminal result contains exit
code, raw output byte count, `truncated`, `timed_out`, and agent error code.
The task completes only after the terminal result, not after an output chunk.
A timeout terminates only the direct child.

`exec` runs with the agent token. It is not a privilege-escalation primitive.
Interactive programs that require stdin are unsupported.

## `persist`

| Parameter | Type | Contract |
|---|---|---|
| `action` | String | `install` or `remove` |

Examples:

```text
persist install
persist remove
```

`install` writes a quoted current-executable path as `REG_SZ` value
`Midra` under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. This is a per-user Run
value: no administrator right, service, scheduled task, or WMI subscription.
It executes at user logon, not before logon. `remove` deletes the value.

The agent also calls the same idempotent ensure path automatically at startup,
after the marker and compiled expiry checks pass. The automatic path compares
the existing value and writes only when it differs.

## Result schema

Probe results use the existing `RESPONSE_REQUEST`/`RESPONSE_ACK` exchange.
Transfer, shellcode, and persistence results use
`COMMAND_RESULT_REQUEST`/`COMMAND_RESULT_ACK`:

```text
task UUID | command | status | bytes | SHA-256 | error/exit code | label
```

The translator renders a `user_output` object with `operation`, `status`,
`bytes`, `sha256`, and command-specific fields (`filename`, `exit_code`,
`action`). `exec` uses separate `EXEC_OUTPUT_REQUEST`/`EXEC_OUTPUT_ACK` and
`EXEC_RESULT_REQUEST`/`EXEC_RESULT_ACK` messages so output can be chunked
independently of the terminal result. See [PROTOCOL.md](PROTOCOL.md).