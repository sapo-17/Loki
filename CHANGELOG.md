# Changelog

## 1.0.0 — Midra rename and restructure (unreleased)

- Renamed the payload type, binary, service, translator, registry value,
  marker, paths, documentation, and repository identity from Loki to Midra.
- Removed the brand prefix from internal C symbols and macros; renamed the
  wire reader/writer types to avoid identifier shadowing.
- Flattened the payload folder into `code/`, moved `agent_code` to `source/`,
  `agent_functions` to `functions/`, and moved headers to `source/include/`.
- Restored the `PayloadType.agent_code_path` contract for the flattened `source/` directory after the first service install exposed the missing class attribute.
- Added `scripts/install-mythic.sh` to stage the exact `Payload_Type/midra`
  layout required by Mythic CLI without keeping `Payload_Type` in the repository.
- Updated version metadata to 1.0.0 and retained protocol v4.
- Updated tests, build instructions, Dockerfile user, and documentation.

## 0.3.0 — Exec and Foliage sleep (2026-12-07)

- Bumped the wire protocol to v4 and added `exec` task, output-chunk, and
  terminal-result messages.
- Added `exec`: generic native program launch with `cmd.exe`, `powershell.exe`,
  `pwsh.exe`, or an absolute path; `CREATE_NO_WINDOW`, `SW_HIDE`, merged
  stdout/stderr, explicit inherited-handle list, `NUL` stdin, per-task timeout,
  and per-task output cap.
- Streams `exec` output to Mythic in UTF-8-safe chunks before the terminal
  result; `exec` reports exit code, raw output bytes, truncation, timeout, and
  agent error code.
- Added Python command and translator support for `exec`, including exec task
  encoding and plain-text output chunks.
- Reworked the sleep mask to a Foliage-inspired APC worker: suspended worker,
  one APC pointing at the RX stub, alertable wait, encrypted image during the
  sleep, event completion. This is a single-APC adaptation, not a full
  multi-APC Foliage port.
- Added `exec_test.exe` and protocol/translator coverage for the exec path.
- Added the `transfer_root` Mythic build parameter with absolute local-path
  validation; the default remains `C:\ProgramData\Loki\Transfer`.
- Replaced the local-only `loki-builder:latest` base with a public,
  digest-pinned `python:3.12-slim-bookworm` builder. The service runs as the
  unprivileged `loki` user, and the build context excludes tests, generated
  configuration, build output, logs, archives, and credential material.
- Switched the source license from BSD 3-Clause to MIT.
- Updated README, architecture, commands, protocol, limitations, security, and
  testing documentation; payload version is 0.3.0.
- Reworked the public README for the Loki repository: project scope, quick start,
  commands, build parameters, safety model, limitations, and testing evidence.

**OBSERVED:** 32 Python tests passed, including custom `transfer_root` header
rendering and invalid-path rejection; portable C protocol v4 test passed; strict
MinGW build produced the agent and validation set including `exec_test.exe`;
Windows exec test passed cmd defaults, PowerShell defaults, output cap, and
timeout; Windows sleep-mask test passed with Foliage-style APC worker
(`changed=1 restored=1 probe-exit=0`). The 0.3.0 service, protocol v4, and
`exec` command are registered in Mythic. A 0.3.0 payload was built through the
GraphQL API, deployed on an isolated Windows test host, and live-tasked:
`exec whoami` returned the local administrator context (task 31, 21 bytes, exit 0) and PowerShell
`Write-Output loki-powershell` returned `loki-powershell` (task 32, 17 bytes,
exit 0). The agent survived multiple Foliage-style sleep cycles.

A payload 6 build with `transfer_root=D:\Lab\Loki Transfer` completed
successfully; the build message and the artifact's wide strings contained that
custom path. The Windows test host had no `D:` volume, so a payload 7 build with
`transfer_root=C:\Lab\Loki Transfer` was deployed. Download task 43 returned
`custom-root.txt` (39 bytes, SHA-256 `008c7422...`); upload task 44
wrote `custom-upload.bin` (39 bytes, same SHA-256). The JSONL audit entries were
written under `C:\Lab\Loki Transfer`.

**NOT TESTED:** hostile/malformed live transport frames and arbitrary shellcode
crash containment.

## 0.2.0 — Loki persistent shellcode-only agent (unreleased)

- Rebranded the payload type, binary, Python package, translator, C symbols,
  headers, service, and documentation to Loki.
- Renamed the transfer commands from `lab_download`/`lab_upload` to
  `download`/`upload`.
- Removed the abandoned COFF/BOF loader work. The agent has no COFF parser,
  reflective PE loader, or DLL plugin loader.
- Replaced the one-shot lifecycle with a persistent check-in/poll loop that
  accepts up to eight tasks per request, reconnects on transport failure, and
  sleeps with configurable jitter.
- Added a static command table and moved command dispatch out of `main.c`.
- Added `shellcode_execute`: chunked fetch, SHA-256 verification, RW→RX
  allocation, in-process thread execution, and exit-code reporting.
- Added automatic current-user Run persistence plus `persist install|remove`;
  the startup ensure is idempotent and writes no service, scheduled task, WMI,
  or elevation artifact.
- Added an RC4-drop768 masked idle sleep path: a random 32-byte per-sleep key,
  a copied RX stub, and restoration of protections on wake. RC4 is used only
  as a fast obfuscation stream, not as a modern confidentiality primitive.
- Removed the synthetic-name and 1 MiB transfer limits. Transfer commands now
  accept any safe ASCII basename, any file type, and any size representable by
  the UINT32 chunk count; chunks are 65,000 bytes.
- Increased the protocol body ceiling to 65,536 bytes and bumped the protocol
  to v3. Added batched task encoding and `shellcode_execute`/`persist` task and
  result messages.
- Added Python commands for `shellcode_execute` and `persist`, updated the
  builder metadata and C2 deviations for callback interval/jitter, and made
  the payload a GUI-subsystem executable with no console output.
- Added Windows validation programs for the sleep mask, in-process shellcode,
  HKCU Run persistence, and the updated transfer paths.

**OBSERVED:** 24 Python tests passed; the portable C protocol test passed; the
strict MinGW build produced the agent and the validation set (sleep, shellcode,
persistence, transfer, debug harness, debug observer) as PE32+ x86-64 with
warnings treated as errors. On Windows Server 2019: sleep-mask
test passed (RC4-drop768 changed=1 restored=1), shellcode test returned exit code 42,
persistence test exercised automatic ensure, install, and remove with no residual value,
transfer tests passed all filesystem/ACL/integrity cases, and the dormant agent
stayed alive for 4 s with no marker and no network.

**OBSERVED:** live Mythic tasking end to end through listener `loki-http` on
`<lab-listener-ip>:8081`: Loki check-in, `environment_probe`, `download`, `upload`,
`shellcode_execute`, and `persist` install/remove all completed successfully.
The old `conan` and `conan_transfer` services, payloads, callbacks, tasks, and
payload-specific C2 instances were cleaned from Mythic.

**NOT TESTED:** hostile/malformed live transport frames and crash containment
for arbitrary shellcode. No PE/COFF loader path exists.

## Unreleased

- Split session framing, task parsing, and native command execution out of
  `main.c` without changing task APIs, protocol messages, filesystem controls,
  or transfer bounds.
- Reworked the public technical documentation and added a standalone
  publication security review.
- Replaced laboratory-specific values in public test fixtures with synthetic
  examples.
- Added the operator-selected MIT source license after ownership
  confirmation.

**OBSERVED:** 20 Python tests and the portable C protocol test passed after the
refactor; strict MinGW compilation produced the agent and three validation
programs as PE32+ x86-64 with warnings treated as errors.

**NOT TESTED:** the refactored payload has not been executed through live Mythic
on Windows Server 2019.

## 0.1.0 — 2026-11-22

- Forked the validated Loki architecture into payload `loki` without
  modifying the original agent.
- Recorded that Loki has no BOF/COFF executor and implemented the compatible
  alternative as two native built-ins.
- Added fixed-root `download` and `upload` with a 1 MiB limit, 3072-byte
  chunks, SHA-256, exact task/file/chunk correlation, and terminal results.
- Added synthetic-basename policy, canonical handle checks, reparse/hardlink
  rejection, task-specific temporary files, no-replace commit, and JSONL audit.
- Extended the framed protocol to version 2 while retaining check-in,
  environment probe, CNG AES/HMAC, WinHTTP, marker/expiry, and one-task bounds.
- Added Python/C protocol tests, a Windows filesystem harness, and deterministic
  Windows test-host setup, evidence-collection, and cleanup scripts.
- Added a separate `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` observer
  and debugger harness; no debugger behavior was added to the agent.
- Replaced copied documentation with variant architecture, build, protocol,
  threat model, validation, research, evidence, decision, and state records.

**OBSERVED:** 20 Python tests and the portable C protocol test passed; strict
MinGW builds produced PE32+ x86-64 artifacts; Mythic 0.6.0 imports and upload
task-creation hashing/bounds passed.

**NOT TESTED:** live Mythic installation/tasking, Windows test-host execution, end-to-end
transfers, and Windows telemetry. The Windows test host has no QEMU guest-agent channel, and no
credential path was used.
