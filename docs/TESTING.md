# Testing

## Current observed evidence

| Test | Result | Coverage |
|---|---|---|
| Python unit suite | **OBSERVED:** 32 tests passed, exit 0 | Protocol v4, exec task/output/result, task batches, free basename policy, `transfer_root` build configuration, translator codec |
| Portable C protocol test | **OBSERVED:** `protocol C tests: ok`, exit 0 | Shared v4 fixture, frame bounds, probe encoding, u64 codec |
| Mythic `transfer_root` build | **OBSERVED:** payload 6 build success; build message `Transfer root: D:\Lab\Loki Transfer`; `strings -el` on the artifact contains `D:\Lab\Loki Transfer` | Custom build parameter through the installed Loki service |
| Windows custom-root transfer | **OBSERVED:** payload 7 with `C:\Lab\Loki Transfer` checked in; download task 43 returned `custom-root.txt` (39 bytes, SHA-256 `008c7422...`); upload task 44 wrote `custom-upload.bin` (39 bytes, same SHA-256); audit entries are under the custom root | End-to-end download/upload against the configured root |
| Public Docker builder | **OBSERVED:** clean temporary clone built the pinned `python:3.12-slim-bookworm` image with `--no-cache`; MinGW GCC 12, `mythic-container==0.6.0`, and the agent compiled as UID 999 (`loki`); `loki.exe` was 383,322 bytes | Public Dockerfile, `.dockerignore`, non-root service |
| Public service install | **OBSERVED:** `mythic-cli install folder` from the clean clone started `loki`; payload 8 built successfully through the installed service | End-to-end clone-to-payload build |
| Strict MinGW build | **OBSERVED:** exit 0, warnings-as-errors | Agent plus `sleep_mask_test.exe`, `shellcode_test.exe`, `persist_test.exe`, `transfer_tests.exe`, `exec_test.exe`, `debug_harness.exe`, `debug_observer.exe` |
| Windows sleep-mask test | **OBSERVED:** `before masked sleep` / `after masked sleep changed=1 restored=1 probe-exit=0`, exit 0 | Foliage-style APC worker with RC4-drop768 image encryption, proven by a separate reader process, followed by restore |
| Windows shellcode test | **OBSERVED:** `shellcode ran=1 exit=42 error=0`, exit 0 | RW→RX in-process thread execution |
| Windows exec test | **OBSERVED:** `exec tests: ok`, exit 0 | Default cmd flags, PowerShell default flags, merged output, output cap, timeout |
| Windows persistence test | **OBSERVED:** `ensure=1 present-after-ensure=1 install=1 present=1 remove=1 absent=1 errors=0/0`, exit 0 | Automatic ensure plus install/remove of the HKCU Run value |
| Windows transfer tests | **OBSERVED:** all PASS, `transfer Windows tests: ok`, exit 0 | Free basename policy, canonical root, hardlink/reparse rejection, streaming upload, no-overwrite, integrity, audit |
| Dormant agent startup | **OBSERVED:** process alive after 4 s with no marker; stopped manually | Sleep-mask init and dormant loop on the real agent image |
| Live Mythic tasking | **OBSERVED:** Loki callback, environment_probe, download, upload, shellcode_execute, persist, and exec tasks completed successfully | HTTP listener `loki-http`, payload type `loki` 0.3.0, Windows Server 2019 target |

The Windows tests ran as the local Windows test administrator on Windows Server 2019 x64. The
validation executables were served from the isolated Kali host over the lab
network. The persistence harness removes the Run value it creates; the running
agent then re-created it through the startup ensure path.

Live Mythic validation used listener `loki-http` bound to `<lab-listener-ip>:8081`,
payload type `loki` 0.3.0. The custom-root validation used callback display 6;
the earlier exec validation used display 5. The historical 0.2.0 run used
display 2.

The 0.3.0 service and protocol v4 are installed; the `exec` command is
registered in the Mythic database. A fresh 0.3.0 payload was built through the
GraphQL API and deployed. Live 0.3.0 results:

- `exec whoami`: task 31 success, output the local administrator context, 21 bytes,
  exit code 0;
- `exec` with `powershell.exe` and `Write-Output loki-powershell`: task 32
  success, output `loki-powershell`, 17 bytes, exit code 0.

Historical 0.2.0 results:

- `environment_probe`: task 2 success;
- `download`: task 3 success, `probe.txt`, 19 bytes;
- `persist remove`: task 4 success, Run value absent;
- `persist install`: task 5 success, Run value present and pointing to
  `C:\ProgramData\Loki\loki.exe`;
- `shellcode_execute`: task 6 success with a 6-byte `mov eax,42; ret` blob;
- `upload`: task 7 success, `upload-test.bin`, 18 bytes, SHA-256
  `065A547B4D775BC699E4135916FE945CDE0FAB197F57B2370527E6A9BE4A4D85`.

The old `conan` and `conan_transfer` payload types, commands, callbacks,
tasks, payload files, and payload-specific C2 instances were removed or marked
deleted during the deployment cleanup.

## Python suite

```bash
cd <repository>
PYTHONPATH=Payload_Type/loki python3 -m unittest discover -s tests -v
```

Expected: 32 tests, `OK`.

## Portable C protocol test

```bash
cd <repository>
cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
  -I Payload_Type/loki/loki/agent_code/include \
  -I /tmp/loki-build/generated \
  tests/test_protocol.c \
  Payload_Type/loki/loki/agent_code/src/protocol.c \
  Payload_Type/loki/loki/agent_code/src/probe_encode.c \
  -o /tmp/protocol_tests
/tmp/protocol_tests
```

Expected: `protocol C tests: ok` (fixture `task_request_v4.hex`).

## Cross-build

Generate a header with the payload builder or with a local test script, then:

```bash
cd Payload_Type/loki/loki/agent_code
make BUILD_DIR=/tmp/loki-build CONFIG_DIR=/tmp/loki-build/generated \
  all sleep-test shellcode-test persist-test transfer-tests exec-test
```

Expected: no warnings; PE32+ x86-64 artifacts. The agent is linked with
`-mwindows`; the validation programs are console executables.

## Windows tests

Run as an administrator in an isolated lab:

```powershell
C:\ProgramData\LokiValidation\sleep_mask_test.exe
C:\ProgramData\LokiValidation\shellcode_test.exe
C:\ProgramData\LokiValidation\persist_test.exe
C:\ProgramData\LokiValidation\transfer_tests.exe C:\ProgramData\LokiValidation
C:\ProgramData\LokiValidation\exec_test.exe
```

Expected:

- sleep: `before masked sleep`, then `after masked sleep changed=1 restored=1 probe-exit=0`, exit 0;
- shellcode: `shellcode ran=1 exit=42 error=0`, exit 0;
- persistence: `persist ensure=1 present-after-ensure=1 install=1 present=1 remove=1 absent=1 errors=0/0`;
- transfer: `transfer Windows tests: ok`;
- exec: `exec tests: ok` (cmd, PowerShell, output cap, timeout).

The transfer harness creates and removes its own isolated root under the
supplied parent. The persistence harness removes the Run value it creates.

## Dormant agent check

```powershell
$p = Start-Process -FilePath C:\ProgramData\LokiValidation\loki.exe -PassThru
Start-Sleep -Seconds 4
$p.HasExited
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
```

Expected: `False` (the process is alive in the dormant masked-sleep loop). With
no valid marker, no C2 request is made.

## Not covered

- Hostile/malformed protocol frames from a live transport.
- Listener restart/failover and concurrent operators.
- Hostile/malformed shellcode behavior and crash containment.
- Hostile/malformed shellcode behavior and crash containment.
- Sleep-mask interaction with debuggers, EDR, or exception delivery.
- Restore from the lab snapshot.