# Conan Transfer

## Project Overview

Conan Transfer is a C17 Mythic payload type for controlled, one-shot transfer of
synthetic files in an isolated Windows laboratory. It extends the project's
earlier Conan agent architecture with two native commands:

- `lab_download`: fixed Windows test directory to Mythic;
- `lab_upload`: Mythic to the fixed Windows test directory.

The commands are statically linked built-ins. The project does not implement
Beacon Object Files, a COFF loader, dynamic command loading, or transferred-file
execution.

## Educational Context

This repository documents a cybersecurity school laboratory project developed for educational purposes in an isolated and explicitly authorized virtual environment.

The objective is to study Mythic payload development, bounded binary protocols,
Windows filesystem confinement, integrity verification, audit correlation, and
defensive telemetry. It is not a production deployment guide or a general file
management agent.

## Project Goals

- Preserve the original one-shot agent lifecycle and Mythic interfaces.
- Transfer only purpose-built synthetic `.txt` and `.bin` fixtures.
- Constrain all Windows access to one compile-time laboratory directory.
- Reject path traversal, links, arbitrary overwrite, empty files, and files over
  1 MiB.
- Verify transferred data with SHA-256 and record a local JSONL audit trail.
- Keep Windows security research separate from transfer behavior.
- Provide reproducible host tests and a strict Windows cross-build.

## Laboratory Architecture

The authorized environment contains:

- a Kali Linux VM running Mythic, the payload service, translator, and offline
  MinGW toolchain;
- a Windows Server 2019 x64 VM used only for synthetic fixtures and validation;
- a private virtual segment with no forwarding, NAT, VPN path, or Internet
  route.

No address, credential, management URL, or private topology detail is required
by this repository. See [docs/LAB_ENVIRONMENT.md](docs/LAB_ENVIRONMENT.md).

## Repository Structure

| Path | Purpose |
|---|---|
| `Payload_Type/conan_transfer/` | Mythic payload service, translator, Python task commands, and offline container definition |
| `Payload_Type/conan_transfer/conan_transfer/agent_code/` | C17 Windows agent, headers, resources, Makefile, and Windows validation sources |
| `tests/` | Portable Python and C protocol/configuration tests |
| `docs/` | Architecture, build, command, testing, security, protocol, and limitation references |

## Features

- Mythic protocol version 2 with exact-length, bounded binary frames.
- Official Mythic HTTP profile with AES256-HMAC message handling.
- Build-specific marker and expiry gate before network initialization.
- One callback, bounded polling, at most one task, then process exit.
- Native `lab_download` and `lab_upload` commands.
- Fixed Windows root:
  `C:\ProgramData\RedTeamLab\Transfer`.
- ASCII `synthetic-*.(txt|bin)` basename policy, maximum 64 bytes.
- 1 MiB file limit and 3072-byte chunks in both directions.
- Reparse-point, hardlink, canonical-path, and no-overwrite checks.
- Streaming Windows CNG SHA-256 and terminal result correlation.
- Fixed-schema local JSONL audit.

## Build Requirements

The verified laboratory build contract uses:

- Python 3;
- GNU Make;
- `x86_64-w64-mingw32-gcc`;
- Windows SDK import libraries supplied by MinGW;
- `mythic-container==0.6.0`;
- the pre-existing local `conan:latest` builder image.

The Dockerfile deliberately performs no package installation and must not pull a
replacement image. Full versions and compatibility boundaries are in
[docs/BUILD.md](docs/BUILD.md).

## Compilation

The normal build path is the Mythic payload builder, which renders a temporary
`conan_config.h` from the selected private HTTP profile and per-payload key, then
invokes the agent Makefile.

For an offline strict compile with an already generated test configuration:

```bash
cd Payload_Type/conan_transfer/conan_transfer/agent_code
make BUILD_DIR=/tmp/conan-transfer-output \
  CONFIG_DIR=/tmp/conan-transfer-generated \
  all validation
```

Generated configuration contains per-build material and must not be committed.
See [docs/BUILD.md](docs/BUILD.md) before compiling.

## Testing

Current post-refactor evidence:

- **OBSERVED:** 20 Python tests passed.
- **OBSERVED:** the portable C protocol test printed
  `protocol C tests: ok`.
- **OBSERVED:** the agent and three Windows validation programs cross-compiled
  as PE32+ x86-64 with warnings treated as errors.
- **NOT TESTED:** the refactored PE has not been executed on Windows or through
  live Mythic.

Historical version 0.1.0 end-to-end transfer results were reported by the
operator, but they do not replace a post-refactor Windows regression run. See
[docs/TESTING.md](docs/TESTING.md).

## Security Constraints

- Authorized isolated laboratory use only.
- Synthetic files only; no personal, credential, or production data.
- No caller-supplied Windows path or directory.
- No file execution, shell, persistence, privilege escalation, injection,
  credential access, defense bypass, or telemetry modification.
- No public callback address, proxy, redirect, or unsupported HTTP profile.
- No Internet dependency during the verified build workflow.

Details and residual risks are documented in
[docs/SECURITY_CONSIDERATIONS.md](docs/SECURITY_CONSIDERATIONS.md).

## Known Limitations

The process handles one task and one file, has no resume support, supports only
the verified x86-64 Windows/Mythic contract, and cannot determine whether file
contents are genuinely synthetic. Its local audit is not tamper-resistant. The
offline Dockerfile depends on an existing mutable local image tag.

The source in this repository is released under the
[BSD 3-Clause License](LICENSE). External dependencies and locally supplied
builder images retain their own terms. See
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Build](docs/BUILD.md)
- [Laboratory environment](docs/LAB_ENVIRONMENT.md)
- [Native commands](docs/COMMANDS.md)
- [Protocol](docs/PROTOCOL.md)
- [Testing](docs/TESTING.md)
- [Security considerations](docs/SECURITY_CONSIDERATIONS.md)
- [Limitations](docs/LIMITATIONS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Windows research note](docs/WINDOWS_RESEARCH.md)
- [Source provenance](docs/SOURCES.md)

## Credits

Conan Transfer was developed from the earlier project-internal Conan 0.1.0
agent architecture. It integrates with the open-source
[Mythic](https://github.com/its-a-feature/Mythic) framework and uses documented
Microsoft Windows APIs. Upstream names and project references do not imply
endorsement.

Repository source is licensed under BSD-3-Clause. Upstream components retain
their own copyright and license terms.

## Ethical and Legal Notice

Use this project only on systems you own or are explicitly authorized to test,
within documented rules of engagement. Preserve network isolation, use
synthetic data, collect evidence, and remove test artifacts when the laboratory
exercise ends.
