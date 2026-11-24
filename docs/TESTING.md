# Testing

## Evidence labels

- **OBSERVED:** this review captured command output or an existing project
  artifact supports the statement.
- **USER-OBSERVED:** the operator reported the result from the authorized
  Windows/Mythic laboratory; this review did not independently rerun it.
- **NOT TESTED:** no current result is claimed.

## Current post-refactor checks

| Check | Result | Scope |
|---|---|---|
| Python unit suite | **OBSERVED:** 20 tests passed, exit 0 | Protocol framing, translator codec, task dictionaries, filename policy, build configuration, callback restrictions, and transfer bounds |
| Portable C protocol test | **OBSERVED:** `protocol C tests: ok`, exit 0 | Shared protocol-v2 fixture and portable codec behavior |
| Strict MinGW build | **OBSERVED:** exit 0 with warnings treated as errors | Agent plus `debug_harness.exe`, `debug_observer.exe`, and `transfer_tests.exe` |
| Artifact format | **OBSERVED:** four PE32+ x86-64 console executables | Static build output only |
| Refactored payload on SRV19 | **NOT TESTED** | The post-refactor PE was not executed on Windows |
| Refactored payload in live Mythic | **NOT TESTED** | No live callback or task was created during this review |

The strict build used C17 with `-Wall -Wextra -Wpedantic -Werror
-Wconversion -Wshadow`. Build configuration values were synthetic and temporary;
all staging files were removed after verification.

## Reproducible host tests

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

These tests do not contact Mythic, start a listener, or execute Windows code.

## Windows validation programs

`transfer_tests.exe` uses a PID-scoped child directory and synthetic bytes. It
covers filename rejection, empty/oversized files, root and child confinement,
reparse/hardlink rejection, no-overwrite upload commit, incomplete-upload
cleanup, SHA-256, and JSONL audit behavior.

`debug_observer.exe` and `debug_harness.exe` are separate research programs. The
harness starts only its supplied child with `DEBUG_ONLY_THIS_PROCESS`; the
observer reports debugger state and always reports `behavior_changed=false`.
They do not alter agent behavior.

The programs compiled after the refactor but were **NOT TESTED** on SRV19 during
this review.

## Historical laboratory evidence

Before this structural refactor, the operator reported both version 0.1.0
commands completing in the isolated Windows Server 2019 laboratory:

- **USER-OBSERVED:** `lab_download` returned exit code 0; the Mythic artifact
  byte count and SHA-256 matched the terminal result.
- **USER-OBSERVED:** `lab_upload` returned exit code 0; the Windows destination
  size, SHA-256, and final audit status matched.
- **USER-OBSERVED:** a local filesystem harness and harmless debugger observer
  completed successfully on Windows Server 2019.

Those results support the pre-refactor behavior but do not replace a post-change
Windows regression run.

## End-to-end regression matrix

Run each live case with a fresh one-shot payload and synthetic data only.

| Case | Expected result | Current post-refactor status |
|---|---|---|
| Mythic to `synthetic-upload.txt` | Exact bytes, matching SHA-256, success audit | **NOT TESTED** |
| `synthetic-download.txt` to Mythic | Exact bytes, matching SHA-256, success audit | **NOT TESTED** |
| Missing synthetic download | Terminal error; no completed file | **NOT TESTED** |
| File over 1 MiB | Rejected before transfer or open, as applicable | **NOT TESTED** live; unit coverage **OBSERVED** |
| Traversal, absolute path, ADS, or invalid extension | Rejected before filesystem access | **NOT TESTED** live; unit coverage **OBSERVED** |
| Hardlink or reparse-point child | Rejected | **NOT TESTED** post-refactor |
| Existing upload destination | Original file preserved; terminal error | **NOT TESTED** post-refactor |
| Interrupted upload | Temporary file removed; no final destination | **NOT TESTED** post-refactor |

For each case preserve the Mythic task UUID, task state transitions, terminal
result, Windows audit records, independent source/destination hashes, and
relevant telemetry. A task is not verified merely because it was submitted or a
chunk was acknowledged.

## Microsoft Defender interpretation

During the historical PoC interval, the operator reported only Defender
Operational event IDs 1151 and 2001. No detection or block event was observed in
that reviewed set. This does not prove that no scan occurred, that another log
source was silent, or that future builds will produce the same result.
