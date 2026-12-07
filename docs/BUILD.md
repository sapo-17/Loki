# Build

## Requirements

- Docker Engine with network access for the first image build;
- MinGW-w64 GCC targeting x86_64 Windows;
- GNU make;
- Python 3 for the payload service and generated header;
- Mythic 3.x with `mythic-container==0.6.0` for the payload service.

`Payload_Type/loki/Dockerfile` is a public builder. Its base image is pinned
by digest and installs the x86_64 MinGW toolchain, make, and
`mythic-container==0.6.0`. No local `loki-builder` image is required. The
service runs as the unprivileged `loki` container user.

The first build pulls the pinned Python base image, Debian packages, and the
pinned Python package. A fully offline lab must pre-populate those layers or
use a locally built image with the same toolchain.

The verified build used MinGW-w64 GCC 12 and produced a GUI-subsystem PE32+
x86-64 agent. `mythic-container==0.6.0` was installed from PyPI.

## Mythic service install

The repository root contains the Mythic service `config.json` and the
`Payload_Type/loki` folder. From the Mythic installation:

```bash
sudo ./mythic-cli install folder /path/to/this/repository -f
```

The service container is named `loki`; the payload type and translator are
`loki` and `loki_translator`. The builder starts the container and syncs the
six command definitions.

The installation builds the service image from the repository Dockerfile,
pinned base digest, and the `.dockerignore` in `Payload_Type/loki`. The
builder does not require a pre-existing local image.

## Generated configuration

The Mythic builder writes `build/generated/loki_config.h` from the payload
UUID, AES key, callback host/port/path, TLS flag, User-Agent, marker path/token,
transfer root, chunk size, sleep interval/jitter, and build/expiry times.
The repository's `include/loki_config.h.in` documents the required symbols and
is never compiled directly.

The build accepts only an official Mythic `http` profile with AESPSK
`aes256_hmac`, no proxy, and a private/loopback/link-local or `localhost`/`.test`
callback host. `callback_interval` and `callback_jitter` are validated; the
defaults are 15 seconds and 20 percent.

## Transfer root build parameter

The payload builder exposes one build parameter:

| Name | Type | Default | Contract |
|---|---|---|---|
| `transfer_root` | String | `C:\ProgramData\Loki\Transfer` | Absolute local Windows directory for download, upload, and audit |

Validation rules:

- 1-240 printable ASCII characters;
- absolute drive path, for example `C:\ProgramData\Loki\Transfer` or
  `D:\Lab\Loki Transfer`;
- no UNC or device path (`\\server\share`, `\\?\C:\...`);
- no relative drive path (`C:folder`);
- no empty, `.` or `..` component;
- no `\`, `/`, `:`, `*`, `?`, `"`, `<`, `>`, or `|` inside components;
- no component ending in a space or dot;
- no Windows reserved device name such as `CON`, `NUL`, `COM1`, or `LPT1`;
- no trailing backslash in the generated value; a supplied trailing backslash is
  removed.

Invalid values fail the payload build before compilation. The directory is not
created by the agent. Create it on the target before
deployment and grant the agent account the access it needs:

```powershell
New-Item -ItemType Directory -Force -Path 'D:\Lab\Loki Transfer'
```

The agent needs read access to the root and to downloaded files. It needs
write access to create the JSONL audit during both `download` and `upload`, and
to write uploaded files. If the root is missing or is a reparse point, transfer
commands fail with error code `2`. The build message reports the selected root. The command
accepts only a basename; it never accepts a task-supplied directory.

## Agent build

```bash
cd Payload_Type/loki/loki/agent_code
make BUILD_DIR=/tmp/loki-build CONFIG_DIR=/tmp/loki-build/generated all
```

`all` builds:

```text
/tmp/loki-build/loki.exe
```

The agent link uses `-mwindows`; `WinMain` is the entry point and no console is
created. The strict flags are:

```text
-std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
-ffunction-sections -fdata-sections -fstack-protector-strong
-Wl,--gc-sections,--dynamicbase,--nxcompat,--high-entropy-va
```

## Validation targets

```bash
make BUILD_DIR=/tmp/loki-build CONFIG_DIR=/tmp/loki-build/generated \
  sleep-test shellcode-test persist-test transfer-tests exec-test
```

| Target | Artifact | Purpose |
|---|---|---|
| `sleep-test` | `sleep_mask_test.exe` | Masked image sleep and restore |
| `shellcode-test` | `shellcode_test.exe` | RW→RX in-process thread execution |
| `persist-test` | `persist_test.exe` | HKCU Run install/remove |
| `transfer-tests` | `transfer_tests.exe` | Filesystem, ACL, integrity, audit |
| `exec-test` | `exec_test.exe` | No-window cmd/PowerShell execution, merged output, cap, timeout |
| `research` | `debug_harness.exe`, `debug_observer.exe` | Isolated debugger observation |
| `validation` | all of the above | Aggregate validation build |

These targets do not contact Mythic, start a listener, or use the isolated lab
network. Run the Windows executables only on an authorized test host.

## Python tests

```bash
PYTHONPATH=Payload_Type/loki python3 -m unittest discover -s tests -v
```

## Clean

```bash
make BUILD_DIR=/tmp/loki-build CONFIG_DIR=/tmp/loki-build/generated clean
```

`clean` removes only the selected build directory. Generated configuration is
excluded from source control. Never commit `loki_config.h`, build IDs, AES
keys, marker tokens, or target evidence.