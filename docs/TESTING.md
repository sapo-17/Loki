# Testing

## Current 1.0.0 validation

The 1.0.0 refactor was validated on the local Kali host and in the public
Docker builder. Windows runtime tests were not rerun after the rename because
the Windows guest agent was unavailable during this pass.

| Test | Result | Coverage |
|---|---|---|
| Python unit suite | **OBSERVED:** 32 tests passed, exit 0 | Protocol v4, exec task/output/result, task batches, basename policy, `transfer_root` configuration, translator codec |
| Portable C protocol test | **OBSERVED:** `protocol C tests: ok`, exit 0 | Shared v4 fixture, frame bounds, probe encoding, u64 codec |
| Strict MinGW build | **OBSERVED:** exit 0 with warnings-as-errors; `midra.exe` was 381,990 bytes | Full agent plus `sleep_mask_test.exe`, `shellcode_test.exe`, `persist_test.exe`, `transfer_tests.exe`, `exec_test.exe`, `debug_harness.exe`, `debug_observer.exe` |
| Docker builder | **OBSERVED:** image built from `code/`; service user `midra` (UID 999); `import functions.builder` succeeded; full agent and validation targets compiled | Dockerfile, `.dockerignore`, non-root service, flattened package layout |
| Mythic service install | **OBSERVED:** `scripts/install-mythic.sh` staged `Payload_Type/midra`, `mythic-cli` installed the `midra` container, and the service ran as UID 999 | Staging compatibility with Mythic CLI and flattened `code/` layout |
| Mythic payload build | **OBSERVED:** payload 11 built through the installed Midra service; marker `MIDRA-LAB-V1`, default root `C:\ProgramData\Midra\Transfer` | Full service-to-agent build path |
| Windows runtime tests for 1.0.0 | **NOT TESTED** | the Windows guest agent was not connected; the 0.3.0 baseline below remains historical evidence |
| Live Mythic check-in/tasking for 1.0.0 | **NOT TESTED** | no 1.0.0 callback was deployed after the rename |

## Historical 0.3.0 baseline

The 0.3.0 release was validated before the Midra rename and repository
restructure. The following results are historical and are not claimed as
1.0.0 runtime evidence:

- 32 Python tests passed;
- the portable C protocol test passed;
- strict MinGW builds produced PE32+ x86-64 artifacts with warnings-as-errors;
- Windows sleep-mask, shellcode, persistence, transfer, and `exec` validation
  programs passed on Windows Server 2019 x64;
- a payload built through the installed Mythic service checked in through the
  isolated HTTP listener and completed `environment_probe`, `download`,
  `upload`, `shellcode_execute`, `persist`, and `exec` tasks;
- a clean-clone Docker build and a payload build through the installed
  service succeeded;
- payload 8 built successfully after a clean clone installation.

Historical custom-root transfer results:

- download task 43 returned `custom-root.txt` (39 bytes, SHA-256
  `008c7422...`);
- upload task 44 wrote `custom-upload.bin` (39 bytes, same SHA-256);
- audit records were written under the configured root.

Historical `exec` results:

- `exec whoami` returned the local administrator context, 21 bytes, exit code 0;
- PowerShell `Write-Output loki-powershell` returned `loki-powershell`, 17
  bytes, exit code 0.

The historical 0.2.0 results and the earlier transfer tasks remain in the
project history; they are not current-version claims.

## Python suite

```bash
cd <repository>
PYTHONPATH=code python3 -m unittest discover -s tests -v
```

Expected: 32 tests, `OK`.

## Portable C protocol test

```bash
cd <repository>
cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
  -I code/source/include \
  tests/test_protocol.c \
  code/source/src/protocol.c \
  code/source/src/probe_encode.c \
  -o /tmp/protocol_tests
/tmp/protocol_tests
```

Expected: `protocol C tests: ok` (fixture `task_request_v4.hex`).

## Cross-build

Generate a header with the payload builder or with a local test script, then:

```bash
cd code/source
make BUILD_DIR=/tmp/midra-build CONFIG_DIR=/tmp/midra-build/generated \
  all sleep-test shellcode-test persist-test transfer-tests exec-test
```

Expected: no warnings; PE32+ x86-64 artifacts. The agent is linked with
`-mwindows`; the validation programs are console executables.

## Windows tests

Run as an administrator in an isolated lab:

```powershell
C:\ProgramData\MidraValidation\sleep_mask_test.exe
C:\ProgramData\MidraValidation\shellcode_test.exe
C:\ProgramData\MidraValidation\persist_test.exe
C:\ProgramData\MidraValidation\transfer_tests.exe C:\ProgramData\MidraValidation
C:\ProgramData\MidraValidation\exec_test.exe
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
$p = Start-Process -FilePath C:\ProgramData\MidraValidation\midra.exe -PassThru
Start-Sleep -Seconds 4
$p.HasExited
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
```

Expected: `False` (the process is alive in the dormant masked-sleep loop). With
no valid marker, no C2 request is made.

## Not covered

- 1.0.0 Windows runtime, persistence, shellcode, and sleep-mask behavior.
- 1.0.0 live Mythic check-in and tasking.
- Hostile/malformed protocol frames from a live transport.
- Listener restart/failover and concurrent operators.
- Hostile/malformed shellcode behavior and crash containment.
- Sleep-mask interaction with debuggers, EDR, or exception delivery.
- Restore from a lab snapshot.