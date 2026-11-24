# Build guide

## Verified development environment

| Component | Observed version or contract |
|---|---|
| Development host | Ubuntu 26.04 x86-64, kernel 7.0.0-44-generic |
| Offline builder VM | Kali GNU/Linux 2026.3 x86-64, kernel 7.2.15+kali-amd64 |
| Host Python | 3.14.4 |
| Kali Python | 3.14.10 |
| Host GCC | 15.2.0, used only for portable C tests |
| Windows cross-compiler | `x86_64-w64-mingw32-gcc (GCC) 16-win32` |
| GNU Make | 4.4.1 |
| Docker in Kali | 28.5.2 |
| Payload type | `conan_transfer` 0.1.0 |
| Binary protocol | 2 |
| Python API | `mythic-container==0.6.0` |
| Historical Mythic integration | CLI 3.4.0.61 and server 3.4.36 |
| Target | Windows Server 2019 x64 |

The host does not provide the required MinGW cross-compiler. Windows builds were
therefore performed in the authorized Kali VM with the pre-existing local
`conan:latest` image. The Dockerfile inherits that image and performs no package
installation. The verified workflow did not pull a replacement image or contact
an Internet endpoint.

## Source and generated configuration

Agent sources are under:

```text
Payload_Type/conan_transfer/conan_transfer/agent_code
```

The Makefile requires a generated `conan_config.h`. In a normal Mythic build,
`agent_functions/builder.py` validates the selected HTTP profile and renders the
header in a temporary build directory. It includes:

- payload UUID and per-payload AES key;
- private callback host, port, path, TLS flag, and user agent;
- exact build marker and expiry;
- fixed transfer root, audit filename, 1 MiB limit, and 3072-byte chunk size;
- bounded poll interval and attempt count.

`include/conan_config.h.in` documents the C contract but is never compiled.
Generated headers contain per-build material and must not be committed, logged,
or copied into a publication archive.

## Build requirements

- C17-capable MinGW-w64 cross-compiler and `windres`;
- GNU Make;
- Windows import libraries for WinHTTP, CNG, Crypt32, IP Helper, Advapi32,
  Winsock, Secur32, and Ntdll;
- Python 3 and `mythic-container==0.6.0` for the payload service;
- a locally trusted builder image that satisfies the Dockerfile contract.

The Makefile applies:

```text
-std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
-ffunction-sections -fdata-sections -fstack-protector-strong
-Wl,--gc-sections,--dynamicbase,--nxcompat,--high-entropy-va
```

## Host tests

From the repository root:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v

tmp="$(mktemp -d)"
cc -std=c17 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
  -IPayload_Type/conan_transfer/conan_transfer/agent_code/include \
  tests/test_protocol.c \
  Payload_Type/conan_transfer/conan_transfer/agent_code/src/protocol.c \
  Payload_Type/conan_transfer/conan_transfer/agent_code/src/probe_encode.c \
  -o "$tmp/test_protocol"
"$tmp/test_protocol"
rm -rf "$tmp"
```

These tests do not require Mythic or Windows and do not send network traffic.

## Strict Windows cross-build

With a temporary generated header already present in
`/tmp/conan-transfer-generated/conan_config.h`:

```bash
cd Payload_Type/conan_transfer/conan_transfer/agent_code
make BUILD_DIR=/tmp/conan-transfer-output \
  CONFIG_DIR=/tmp/conan-transfer-generated \
  all validation
```

Targets and outputs:

| Target | Output | Purpose |
|---|---|---|
| `all` | `conan-transfer.exe` | One-shot Windows agent |
| `observer` | `debug_observer.exe` | Harmless debugger-state observer |
| `harness` | `debug_harness.exe` | Starts only the observer child under a debugger |
| `transfer-tests` | `transfer_tests.exe` | Windows filesystem, integrity, and audit harness |
| `validation` | all three validation executables | Aggregate validation build |

`make clean` removes the selected build directory. Build output and generated
configuration are intentionally excluded from source control.

## Mythic builder behavior

The payload builder:

1. accepts exactly one official HTTP C2 profile;
2. requires `AESPSK=aes256_hmac` with matching 32-byte keys;
3. rejects proxies, redirects, public callback IPs, unsupported non-laboratory
   DNS names, and unsupported custom headers;
4. creates a random build ID and a 14-day marker/expiry gate;
5. compiles the fixed transfer root, 1 MiB limit, 3072-byte chunk size, and
   audit filename into a temporary header;
6. invokes `make` without a shell;
7. returns only `conan-transfer.exe`;
8. reports marker/root metadata without logging the AES key.

## Verification result

**OBSERVED after the structural refactor:**

- 20 Python tests passed with exit code 0;
- the portable C protocol test printed `protocol C tests: ok`;
- `make ... all validation` completed with warnings treated as errors;
- the agent and all three validation programs were identified as PE32+ x86-64
  Windows console executables;
- temporary source, generated configuration, objects, and binaries were removed
  from the Kali staging directory.

**NOT TESTED after the structural refactor:** live Mythic payload build,
callback, task delivery, Windows execution, and end-to-end hash comparison.

## Compatibility boundaries

- The public source does not provide the local `conan:latest` base image, so the
  Dockerfile is not a self-bootstrapping build environment.
- A different image behind that mutable tag is not equivalent to the observed
  toolchain.
- Other MinGW, Mythic, `mythic-container`, Windows, and architecture versions
  are not verified.
- Successful compilation does not establish runtime correctness; follow
  [TESTING.md](TESTING.md) for the Windows/Mythic regression matrix.
