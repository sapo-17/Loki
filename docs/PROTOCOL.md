# Conan Transfer protocol v2

All integers use network byte order. UUIDs are 16 RFC 4122 bytes. Parsers
consume exact lengths and reject unknown versions, flags, kinds, trailing data,
and bodies larger than 4096 bytes.

## Frame

| Field | Size | Contract |
|---|---:|---|
| Magic | 4 | ASCII `CNAN` |
| Version | 1 | `2` |
| Message kind | 1 | fixed enum below |
| Flags | 2 | zero |
| Body length | 4 | 0–4096 |
| Body | variable | exact declared length |

| Request | Kind | Response | Kind |
|---|---:|---|---:|
| Check-in | `0x01` | Check-in | `0x81` |
| Get one task | `0x02` | Task | `0x82` |
| Probe result | `0x03` | Probe ACK | `0x83` |
| Download registration | `0x04` | Registration ACK | `0x84` |
| Download chunk | `0x05` | Chunk ACK | `0x85` |
| Upload chunk request | `0x06` | Upload chunk | `0x86` |
| Terminal transfer result | `0x07` | Result ACK | `0x87` |

The frame is the translator's custom blob. Mythic prepends the 16-byte payload
or callback UUID, encrypts with the payload AES key, appends HMAC-SHA256, and
base64-encodes the complete message.

## Task encoding

The agent requests exactly one task. The task response starts with count `0` or
`1`; a present task then contains task UUID and command ID.

| Command | ID | Additional fields |
|---|---:|---|
| `environment_probe` | `0x01` | none |
| `lab_download` | `0x02` | basename as `text8` |
| `lab_upload` | `0x03` | Mythic file UUID, basename, `u64` size, 32-byte SHA-256 |

`text8` is one unsigned length byte followed by exact UTF-8 bytes. The transfer
commands apply the stricter ASCII synthetic-basename policy before filesystem
access.

## Download: SRV19 to Mythic

Registration body:

```text
task_uuid | total_chunks:u32 | chunk_size:u32 | filename:text8
```

The ACK contains success plus the Mythic file UUID. Each chunk then contains:

```text
task_uuid | file_uuid | chunk_number:u32 | length:u16 | bytes
```

Chunk numbers start at one. Length is 1–3072 bytes. Mythic's response echoes the
acknowledged chunk number, which the agent verifies before reading the next
chunk.

## Upload: Mythic to SRV19

The agent requests:

```text
task_uuid | file_uuid | chunk_number:u32
```

The translator maps this to Mythic's `post_response.upload` contract with a
3072-byte chunk request. The response contains success, file UUID, total chunk
count, chunk number, `u16` length, and bytes. The agent verifies UUID, stable
total, sequence, per-chunk bounds, declared total size, and final SHA-256 before
commit.

## Terminal result

Both transfers finish with:

```text
task_uuid | command:u8 | status:u8 | bytes:u64 | sha256:32 |
error_code:u32 | filename:text8
```

On failure the digest is all zero and the translator emits `sha256: null`.
Mythic receives `completed=true`, `success|error`, operation, basename, byte
count, hash, and numeric error code. Registration/chunk acknowledgements do not
mark the task complete.

## Correlation

The translator adds a private `conan_transfer_stage` field to each Mythic
response. The installed Mythic server reflects non-reserved response keys, so
the translator can encode the correct custom ACK for registration, download
chunk, upload chunk, or terminal result. The field is not written to the target
filesystem.

## Probe result

The existing 16-byte normalized probe schema is unchanged. Its
`behavior_changed` field remains zero. No raw firmware, registry, service, or
process strings are sent in probe output.
