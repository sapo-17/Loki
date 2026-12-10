# Midra

**A persistent x64 Mythic agent for authorized Windows red-team scopes.**

Midra is a small, modular C17 agent for Mythic 3.x. It provides streaming file
transfer, in-process x64 shellcode execution, command execution without a
console window, current-user Run-key persistence, and a Foliage-inspired APC
sleep mask. It is deliberately not a COFF/BOF loader, a reflective PE loader, a
DLL plugin host, or a remote-injection framework.

> **Repository:** [`Midra`](https://github.com/sapo-17/Midra)<br>
> **Payload type:** `midra` · **Translator:** `midra_translator`<br>
> **Version:** 1.0.0 · **License:** MIT<br>
> **Status:** lab-ready; not a production C2 platform and not an EDR/AV bypass.

This repository is for authorized security research, adversary emulation, and
defensive validation in an isolated laboratory. It is not a turnkey operation
against third-party systems.

## Why Midra

- **Small, explicit lifecycle.** WinMain performs initialization, the safety
  gate, check-in, task polling, reconnect, jitter, and the dormant/sleep loops.
  Command behavior lives in separate modules behind a static command table.
- **Controlled file transfer.** `download` and `upload` stream in 65,000-byte
  chunks with SHA-256 verification, canonical-root checks, reparse-point and
  hardlink rejection, and no fixed application-level byte ceiling.
- **In-process shellcode only.** `shellcode_execute` verifies the blob, allocates
  RW memory, changes it to RX, and runs it on a thread in the agent process. It
  never creates RWX memory and never parses PE/COFF metadata.
- **No-window native execution.** `exec` launches `cmd.exe`, PowerShell, `pwsh`,
  or an absolute executable with `CREATE_NO_WINDOW`, hidden window state,
  merged stdout/stderr, bounded output, and a per-task timeout.
- **Simple per-user persistence.** A quoted current-executable path is ensured
  under the current user's Run key. No administrator right, service, scheduled
  task, or WMI subscription is required.
- **Explicit safety gate.** A build-specific marker file and a compiled expiry
  window gate all network activity. An invalid or expired build enters a
  dormant masked-sleep loop instead of exiting or calling back.
- **Reproducible builder.** The Mythic payload service builds from a public,
  digest-pinned Docker image and runs as an unprivileged container user.

## Capabilities

| Capability | Implementation |
|---|---|
| C2 transport | Official Mythic `http` profile with the `aes256_hmac` AESPSK envelope; WinHTTP; no proxy and no redirects |
| Lifecycle | Persistent check-in/poll loop with jitter, reconnect, batched tasks, and a dormant mode |
| Commands | Six native commands behind a static table; no command dispatch in `main.c` |
| File transfer | Streaming, any safe ASCII basename, any file type, no fixed application-level ceiling |
| Code execution | Position-independent x64 shellcode in a thread in the agent process |
| Command execution | Generic `exec` for cmd.exe, PowerShell, `pwsh`, or an absolute executable; merged output; no console window |
| Persistence | Automatic `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value named `Midra`; current user only |
| Idle behavior | RC4-drop768 image-section mask driven by a Foliage-inspired APC worker; no network while sleeping |
| Safety gate | Build-specific marker plus compiled build/expiry window |
| Build | MinGW-w64 x64, strict warnings-as-errors, generated per-payload header |
| Protocol | Custom binary protocol v4 with task batching and chunked command output |

## Quick start

### 1. Requirements

- Mythic 3.x with Docker Engine;
- a disposable Kali/Ubuntu host for Mythic and the payload service;
- an isolated Windows Server 2019 x64 (or compatible Windows x64) test target;
- MinGW-w64 x64 and GNU make for local agent builds. The Mythic builder image
  installs them automatically;
- a private lab network. Do not point the callback at a public address.

### 2. Install the payload service

Clone the repository, then run the installer from the Mythic installation:

```bash
git clone https://github.com/sapo-17/Midra.git /path/to/midra
cd /path/to/midra
./scripts/install-mythic.sh /path/to/Mythic
```

The script copies `config.json` and `code/` into a temporary
`Payload_Type/midra` staging directory, because `mythic-cli install folder`
requires `Payload_Type/<agent>`, then invokes the installer. The service
container is named `midra`; the payload type is `midra` and the translator is
`midra_translator`. The builder uses the public `code/Dockerfile` and
`.dockerignore`; no local builder image is required.

### 3. Build a payload

Create a Windows payload in the Mythic UI or through GraphQL and select:

- payload type `midra`;
- exactly one official `http` C2 profile;
- `AESPSK = aes256_hmac`;
- a callback host that is private, loopback, link-local, `localhost`, or
  `.test`;
- the desired `transfer_root` build parameter.

The build message reports the exact marker path, marker token, transfer root,
chunk size, sleep interval, jitter, and expiry time. Use those generated values;
do not copy a marker token from this README.

### 4. Prepare the target

Create the transfer root before deployment. The agent does not create it:

```powershell
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\Midra\Transfer'
```

Create the marker using the exact path and content printed by the build:

```powershell
Set-Content -Path 'C:\ProgramData\Midra\midra.allow' `
  -Value 'MIDRA-LAB-V1:<build-id-from-mythic>' -NoNewline
```

Without a valid marker, or after the compiled expiry, Midra stays in the dormant
masked-sleep loop and makes no network request.

### 5. Deploy and task

Run the generated `midra.exe` as the authorized test user. Midra starts its
persistent loop, ensures the current-user Run value after the safety gate, checks
in, and polls Mythic. Use the Mythic UI to issue commands; `exec` does not
provide an interactive console and its stdin is `NUL`.

## Commands

| Command | Purpose | Example |
|---|---|---|
| `environment_probe` | Read-only hypervisor/resource indicators | `environment_probe` |
| `download` | Fetch one file from the configured transfer root | `download quarterly-report.pdf` |
| `upload` | Write one Mythic file to the transfer root | `upload -file <Mythic file> -filename archive.tar.gz` |
| `shellcode_execute` | Fetch and run x64 shellcode in-process | `shellcode_execute -file <Mythic file>` |
| `exec` | Run a native program without a console window | `exec whoami` |
| `persist` | Install or remove the current-user Run value | `persist install` / `persist remove` |

### Transfer commands

`download` and `upload` accept one plain ASCII basename. They reject path
components, drive qualifiers, alternate data streams, wildcards, Windows
reserved device names, control characters, and trailing dots or spaces. There
is no extension restriction and no fixed byte ceiling in the command; the
protocol's 32-bit chunk count is the practical limit.

`upload` is no-replace: an existing destination fails rather than being
overwritten. Downloads reject zero-byte files, reparse points, and hardlinks.
Every successful transfer verifies SHA-256 and writes a JSONL audit record in
the configured transfer root.

### `exec`

`exec` launches the requested program with `CreateProcessW`,
`CREATE_NO_WINDOW`, `SW_HIDE`, a merged stdout/stderr pipe, an explicit
inherited-handle list, and `NUL` stdin.

Default flags:

| Program | Default flags |
|---|---|
| `cmd.exe` | `/d /s /c` |
| `powershell.exe` / `pwsh.exe` | `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command` |
| Any other executable | none |

A non-empty `flags` value replaces the default. The task result contains the
exit code, raw output byte count, truncation flag, timeout flag, and agent error
code. Output chunks are sent before the terminal result. `timeout_seconds`
ranges from 1 to 3600 (default 30); `max_output_bytes` ranges from 1 to
16,777,216 (default 4 MiB).

Interactive programs that require stdin are not supported. A timeout terminates
only the direct child; grandchildren are not tracked.

### `persist`

`persist install` writes a quoted current-executable path as a `REG_SZ` value
named `Midra` under:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

The agent also performs the same idempotent ensure automatically at startup
after the marker and expiry checks pass. `persist remove` deletes the value for
the current process lifetime. This is per-user persistence at logon, not a
service and not an elevation primitive.

## Build parameters

| Name | Type | Default | Purpose |
|---|---|---|---|
| `transfer_root` | String | `C:\ProgramData\Midra\Transfer` | Absolute local Windows directory used by `download`, `upload`, and the JSONL audit |

The value must be an absolute drive path with printable ASCII components and no
UNC/device path, relative component, alternate stream, wildcard, reserved device
name, or component ending in a space or dot. The directory must already exist
on the target. See [Build](docs/BUILD.md) for the complete validation rules.

## Build from source

The Mythic builder invokes the same Makefile used locally:

```bash
cd code/source
make BUILD_DIR=/tmp/midra-build CONFIG_DIR=/tmp/midra-build/generated all
```

The result is `midra.exe`, a GUI-subsystem PE32+ x86-64 executable with no
console window. The build uses C17 with strict warnings-as-errors, stack
protection, section garbage collection, ASLR, NX compatibility, and
high-entropy VA.

Validation targets:

```bash
make BUILD_DIR=/tmp/midra-build CONFIG_DIR=/tmp/midra-build/generated \
  sleep-test shellcode-test persist-test transfer-tests exec-test
```

Run the resulting Windows programs only on an authorized test host.

## Testing

Python protocol, codec, policy, and build-configuration tests:

```bash
PYTHONPATH=code python3 -m unittest discover -s tests -q
```

Current evidence is recorded in [Testing](docs/TESTING.md). For the 1.0.0
refactor I observed:

- 32 Python tests and the portable C protocol test passing;
- a strict MinGW build with warnings treated as errors, producing
  `midra.exe` (381,990 bytes) and all validation executables;
- a Docker image built from `code/` and running as the unprivileged `midra`
  user, with the service package importing successfully;
- the `midra` service installed through `scripts/install-mythic.sh`, and
  payload 11 built successfully through the live service.

Windows runtime and live Mythic check-in/tasking were not rerun for 1.0.0
after the rename; the documented Windows and live-task results are the
historical 0.3.0 baseline, not 1.0.0 claims.

## Repository layout

```text
code/
  Dockerfile                 public, digest-pinned payload service builder
  .dockerignore              excludes secrets, build output, tests, and evidence
  main.py                    Mythic service entry point
  requirements.txt           pinned Python service dependency
  build_config.py            build-time validation and config.h rendering
  file_policy.py             transfer basename policy
  protocol.py                binary protocol codec
  translator_codec.py        Mythic translator support
  functions/                 Mythic payload type and command definitions
  source/                    C17 agent, headers, Makefile, validation programs
  translator/                Mythic translator
scripts/install-mythic.sh    staging installer for Mythic CLI
docs/                        architecture, commands, protocol, build, testing, limits
tests/                       Python tests and deterministic protocol fixtures
```

## Sleep mask

The idle path encrypts the loaded image sections with RC4-drop768 using a fresh
random 32-byte key per sleep cycle, sleeps, decrypts, and restores section
protections. The encryption loop runs from a copied RX stub outside the
encrypted image. The worker path is Foliage-inspired: a suspended worker thread
receives one APC pointing at the stub, enters an alertable wait, and signals
completion after the decrypt.

This is memory obfuscation. RC4 is used only as a fast stream cipher, not as a
modern confidentiality primitive. The key, context, stub, thread stack, heap,
shellcode allocations, and WinHTTP handles remain outside the encrypted
regions. The project makes no EDR/AV bypass claim. A process with equivalent
access can recover the key and observe the protection changes. This is a
single-APC adaptation, not a full multi-APC Foliage port.

## Limitations

- Windows x64 only; tested on Windows Server 2019 x64. Other Windows x64 builds
  are not validated.
- No COFF/BOF loader, reflective PE loader, DLL plugin loader, or remote-process
  injection.
- `shellcode_execute` is in-process and waits indefinitely for its thread.
  Arbitrary shellcode can hang, exit the process, or create its own threads.
- `exec` is not an elevation primitive; stdin is `NUL`, output is capped per
  task, and a timeout terminates only the direct child.
- Persistence is current-user Run only. It runs at logon, not before logon, and
  does not copy the executable.
- The sleep mask is obfuscation, not a security boundary; thread creation and
  temporary RW protections are observable.
- One official HTTP profile only; no proxy, redirect, domain fronting, or
  multiple C2 profiles.
- Transfer commands accept only a basename and require a pre-existing transfer
  root. Zero-byte downloads and overwriting uploads are rejected.
- Hostile or malformed live transport frames are not tested.

See [Limitations](docs/LIMITATIONS.md) for the full list.

## Security and authorized use

Use Midra only on systems you own or are explicitly authorized to test, within a
defined scope and time window. The project is intended for isolated laboratory
work, defensive validation, and education.

The build gate rejects public callback addresses and gates all network activity
behind a build-specific marker and compiled expiry. It is a safety control, not
a substitute for rules of engagement. Do not commit generated configuration,
marker tokens, AES keys, lab credentials, target evidence, or private
infrastructure details to the public repository.

The service container runs as an unprivileged `midra` user. The public Docker
build context excludes generated configuration, `.env` files, keys, logs,
archives, tests, and build output. Docker, PyPI, and apt remain supply-chain
trust boundaries; inspect and pin dependencies for your own environment.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Commands](docs/COMMANDS.md)
- [Protocol](docs/PROTOCOL.md)
- [Build](docs/BUILD.md)
- [Testing](docs/TESTING.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Limitations](docs/LIMITATIONS.md)
- [Security considerations](docs/SECURITY_CONSIDERATIONS.md)
- [Sources](docs/SOURCES.md)
- [Changelog](CHANGELOG.md)

## Acknowledgements

Mythic and its official HTTP C2 profile provide the service model, C2 profile,
and transport envelope. The Midra translator and agent are original work. The
sleep-mask design is inspired by publicly documented Foliage/Ekko research;
Midra does not include copied third-party source. See [Sources](docs/SOURCES.md)
for references and license notes.

## License

MIT. See [LICENSE](LICENSE).
