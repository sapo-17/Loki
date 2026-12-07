# Loki protocol v4

The translator and agent use a compact binary protocol inside the official
Mythic HTTP profile. Mythic prepends the 16-byte payload/callback UUID,
encrypts with AES-256-CBC, appends HMAC-SHA256, and base64-encodes the wire
message; protocol v4 is the inner framed message.

## Frame

All integers are network byte order. UUIDs are 16 RFC 4122 bytes.

| Field | Size | Contract |
|---|---:|---|
| Magic | 4 | ASCII `CNAN` |
| Version | 1 | `4` |
| Message kind | 1 | enum below |
| Flags | 2 | zero |
| Body length | 4 | 0–65536 |
| Body | variable | exact declared length |

Parsers reject unknown versions, flags, kinds, trailing bytes, and oversized
bodies. The maximum body is 65,536 bytes; transfer chunks are 65,000 bytes.

| Request | Kind | Response | Kind |
|---|---:|---|---:|
| Check-in | `0x01` | Check-in | `0x81` |
| Get tasks | `0x02` | Task list | `0x82` |
| Probe result | `0x03` | Probe ACK | `0x83` |
| Download registration | `0x04` | Registration ACK | `0x84` |
| Download chunk | `0x05` | Chunk ACK | `0x85` |
| Upload chunk request | `0x06` | Upload chunk | `0x86` |
| Command result | `0x07` | Result ACK | `0x87` |
| Exec output | `0x08` | Exec output ACK | `0x88` |
| Exec result | `0x09` | Exec result ACK | `0x89` |

## Check-in

The agent sends payload UUID, PID, integrity bucket, architecture `1` (x64), IP
count, reserved zero, OS build, host, user, domain, process name, and up to
eight IP strings. The response is callback UUID + accepted byte.

## Task list

The request body is one byte: the maximum number of tasks requested (1–8). The
agent sends 8.

The response starts with a count (0–8), then for each task:

```text
task UUID | command ID | command arguments
```

Command IDs:

| ID | Command | Arguments |
|---:|---|---|
| `0x01` | `environment_probe` | none |
| `0x02` | `download` | filename text8 |
| `0x03` | `upload` | file UUID, filename text8, size u64, SHA-256 |
| `0x04` | `shellcode_execute` | file UUID, size u64, SHA-256 |
| `0x05` | `persist` | action (`1` install, `2` remove) |
| `0x06` | `exec` | program text16, flags text16, command text16, timeout u16, max output u32 |

`text8` is one length byte followed by that many UTF-8 bytes; `text16` is a
big-endian two-byte length followed by UTF-8 bytes. The transfer policy
restricts transfer names to ASCII. Parsers consume exact lengths and reject
trailing data.

## Download flow

1. Agent opens the file and sends `DOWNLOAD_REGISTER_REQUEST` with task UUID,
   total chunks, chunk size, and filename.
2. Translator/Mythic return a file id in `DOWNLOAD_REGISTER_ACK`.
3. Agent sends `DOWNLOAD_CHUNK_REQUEST` for chunk 1..N with task UUID, file id,
   chunk number, data length, and data.
4. Translator acknowledges each chunk with status and chunk number.
5. Agent sends `COMMAND_RESULT_REQUEST` with size, SHA-256, status, and error.

## Upload flow

1. Task contains file UUID, filename, expected size, and SHA-256.
2. Agent sends `UPLOAD_CHUNK_REQUEST` with task UUID, file id, chunk number.
3. Translator/Mythic return `UPLOAD_CHUNK_RESPONSE` with status, file id, total
   chunks, chunk number, length, and data.
4. Agent writes each chunk, verifies final size and SHA-256, commits the file,
   and sends a terminal command result.

The same flow fetches `shellcode_execute` bytes into memory instead of a file.

## Exec output and result

`exec` has a separate output path so stdout/stderr can be delivered before the
terminal result.

Each `EXEC_OUTPUT_REQUEST` body is:

```text
task UUID | sequence u32 | length u16 | UTF-8 data
```

`sequence` starts at one; data is at most 60,000 bytes. The translator emits a
`post_response` with `user_output` as a plain string, `status=success`, and
`loki_stage=exec_output`; it does not mark the task complete. The ACK is one
status byte.

The terminal `EXEC_RESULT_REQUEST` body is:

```text
task UUID | exit code u32 | raw output bytes u64 | truncated u8 | timed_out u8 |
agent error code u32
```

The translator emits `completed=true`, `status=success|error`, and a
`user_output` object with `operation=exec`, `exit_code`, `output_bytes`,
`truncated`, `timed_out`, `status`, and `error_code`. A non-zero command exit
code is a successful task result; `timed_out` or an agent error marks the task
as an error.

## Command result

```text
task UUID | command | status | bytes u64 | SHA-256 | error/exit code u32 | label text8
```

- status `0` = success, `1` = error;
- transfer label = basename;
- shellcode label = `shellcode`, error field = thread exit code;
- persist label = `install` or `remove`.

The translator emits a Mythic `post_response` with `completed=true` and a
`user_output` object. Transfer results include `operation`, `filename`,
`bytes`, `sha256`, `status`, and `error_code`. Shellcode results include
`operation`, `bytes`, `sha256`, `exit_code`, and `status`. Persistence results
include `operation`, `action`, `status`, and `error_code`.

Registration and chunk acknowledgements do not complete the task; only the
terminal result does.

## Probe

The probe result remains the existing 16-byte normalized schema. It is sent in
a `RESPONSE_REQUEST` and acknowledged with `RESPONSE_ACK`.

## Correlation

The translator adds a private `loki_stage` field to responses so it
can encode the correct ACK for registration, download chunk, upload chunk, or
terminal result. The field is not written to the target filesystem. Mythic
reflects non-reserved response keys.

## Limits and failures

- Body maximum: 65,536 bytes.
- Transfer chunk size: 65,000 bytes.
- Exec output chunk size: 60,000 UTF-8 bytes.
- Task count: 8.
- Text fields: 255 bytes (transfer policy further restricts names).
- Unknown command IDs, malformed lengths, oversized bodies, or trailing data
  fail closed.
- A failed result ACK causes the agent to drop the session, sleep, and check in
  again.