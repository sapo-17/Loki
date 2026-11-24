# Architecture

## Relationship to Conan 0.1.0

Conan Transfer is a separate variant of the earlier project-internal Conan
agent. It retains the original C17/Win32 implementation model, Mythic builder
and translator boundary, framed protocol, CNG/WinHTTP transport, identity
collection, marker/expiry gate, and one-task lifecycle. The payload name is
`conan_transfer`, the translator name is `conan_transfer_translator`, and the
binary protocol version is 2.

The original agent has no COFF parser, Beacon API compatibility layer,
relocation or import resolver, executable-memory allocation, or dynamic command
registry. Its payload metadata sets `supports_dynamic_loading = False`. Conan
Transfer therefore implements `lab_download` and `lab_upload` as native,
statically linked commands. No BOF loader or new code-execution mechanism was
introduced.

## High-level design

```mermaid
flowchart LR
    UI[Mythic operator task] --> PT[Payload service]
    PT --> TX[Protocol v2 translator]
    TX --> C2[Official HTTP C2 profile]
    C2 --> MAIN[One-shot Windows lifecycle]
    MAIN --> SESSION[Session and task codec]
    MAIN --> CMD[Native command dispatcher]
    CMD --> DL[lab_download]
    CMD --> UL[lab_upload]
    DL --> ROOT[Fixed transfer root]
    UL --> ROOT
    ROOT --> AUDIT[Local JSONL audit]
```

Mythic encrypts and authenticates the translated envelope. The translator maps
Mythic task and file-transfer dictionaries to the bounded protocol frames used
by the Windows process. The process accepts at most one task, posts one terminal
result, and exits.

## Source organization

### Windows agent

| Module | Header | Responsibility |
|---|---|---|
| `src/main.c` | — | Entry point, safety gate, subsystem initialization, check-in orchestration, bounded polling, dispatch, cleanup, and exit code |
| `src/session.c` | `conan/session.h` | Check-in framing, check-in response parsing, one-task request framing, and task response parsing |
| `src/command.c` | `conan/command.h` | Probe/download/upload execution, transfer message helpers, acknowledgements, terminal result construction, and digest comparison |
| — | `conan/task.h` | Shared internal `conan_task` representation |
| `src/protocol.c` | `conan/protocol.h` | Exact-length frame, integer, byte, and text codecs |
| `src/transport_winhttp.c` | `conan/transport.h` | WinHTTP exchange and encrypted Mythic envelope transport |
| `src/crypto.c` | `conan/crypto.h` | Windows CNG AES/HMAC operations |
| `src/identity.c` | `conan/identity.h` | Bounded check-in identity collection |
| `src/safety.c` | `conan/safety.h` | Build marker and expiry validation before network initialization |
| `src/transfer.c` | `conan/transfer.h` | Filename policy, handle-based confinement, upload transaction, and JSONL audit |
| `src/sha256.c` | `conan/sha256.h` | Streaming Windows CNG SHA-256 |
| `src/probe.c` | `conan/probe.h` | Existing normalized environment observation |
| `src/probe_encode.c` | `conan/probe.h` | Portable encoding for the normalized probe result |

Headers declare module interfaces and shared data contracts. Implementations are
compiled separately; no source file includes another `.c` file. `task.h` depends
only on the protocol and transfer constants. `session.h` consumes identity and
task types. `command.h` consumes task and transport types. This direction keeps
`main.c` free of command-specific message construction and avoids circular
dependencies.

### Mythic and Python components

| Component | Responsibility |
|---|---|
| `agent_functions/builder.py` | Validates one HTTP profile, renders temporary C configuration, invokes the Makefile, and returns only the PE |
| `agent_functions/lab_download.py` | Parses and validates a synthetic download basename |
| `agent_functions/lab_upload.py` | Validates a selected Mythic file, size, destination basename, and source SHA-256 |
| `protocol.py` | Protocol-v2 task and response codec plus Mythic file-transfer dictionaries |
| `translator_codec.py` | Encrypted-envelope boundary used by the translation service |
| `translator/translator.py` | Mythic translation-container integration |
| `file_policy.py` | Task-side synthetic basename policy shared by both commands |

## Entry-point refactor

Before the structural refactor, `main.c` contained 811 lines and combined the
lifecycle with task codecs, transfer message helpers, and all command
implementations. It now contains 150 lines and retains only:

- required includes and process exit codes;
- local lifecycle state;
- marker, identity, crypto, and WinHTTP initialization;
- check-in and bounded one-task polling;
- command selection;
- result reporting and deterministic cleanup.

The moved functions retain their prior control flow, constants, frame formats,
error codes, audit calls, and filesystem APIs. Mythic command names, task
parameters, external payload metadata, protocol IDs, and transfer restrictions
are unchanged.

## Lifecycle

1. Zero local state and print the laboratory banner.
2. Validate the exact build marker and expiry. Failure occurs before any network
   request.
3. Collect bounded identity fields.
4. Initialize Windows CNG and WinHTTP.
5. Build and exchange check-in; retain the callback UUID.
6. Poll at the configured interval for at most the configured attempt count.
7. If no task arrives, exit successfully without persistence.
8. Dispatch one of `environment_probe`, `lab_download`, or `lab_upload`.
9. Post a terminal result for the selected command.
10. Destroy transport and crypto state, zero sensitive buffers, and exit.

The process does not install itself, create an autorun entry, load a transferred
file, or accept a second task.

## Transfer architecture

### Download

The agent validates a basename, opens the fixed root, opens and verifies the
child by handle, fixes its bounded size, registers a Mythic download, and sends
numbered chunks while computing SHA-256. The final result reports exact bytes,
digest, and error code. Registration and chunk acknowledgements do not complete
the task.

### Upload

The payload service fetches the selected Mythic file during task creation,
enforces 1–1,048,576 bytes, and inserts exact size and SHA-256 into tasking. The
agent creates a task-specific temporary file with `CREATE_NEW`, validates every
numbered chunk, writes and hashes exact bytes, then flushes and renames without
replacement. Failure removes only the owned temporary file.

Both commands use the same fixed root, filename policy, SHA-256 implementation,
terminal result schema, and audit facility. Neither accepts a path or executes
content.

## Dependencies

Runtime imports are limited to Windows system libraries used for process,
filesystem, network, identity, IP, CNG, and security APIs. The Python payload
service pins `mythic-container==0.6.0`. The offline Dockerfile inherits the
pre-existing local `conan:latest` builder image and installs nothing.

Protocol details are in [PROTOCOL.md](PROTOCOL.md); command contracts are in
[COMMANDS.md](COMMANDS.md); residual risks are in
[SECURITY_CONSIDERATIONS.md](SECURITY_CONSIDERATIONS.md).
