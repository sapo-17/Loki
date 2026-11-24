# Changelog

## Unreleased

- Split session framing, task parsing, and native command execution out of
  `main.c` without changing task APIs, protocol messages, filesystem controls,
  or transfer bounds.
- Reworked the public technical documentation and added a standalone
  publication security review.
- Replaced laboratory-specific values in public test fixtures with synthetic
  examples.
- Added the operator-selected BSD 3-Clause source license after ownership
  confirmation.

**OBSERVED:** 20 Python tests and the portable C protocol test passed after the
refactor; strict MinGW compilation produced the agent and three validation
programs as PE32+ x86-64 with warnings treated as errors.

**NOT TESTED:** the refactored payload has not been executed through live Mythic
on Windows Server 2019.

## 0.1.0 — 2026-11-22

- Forked the validated Conan architecture into payload `conan_transfer` without
  modifying the original agent.
- Recorded that Conan has no BOF/COFF executor and implemented the compatible
  alternative as two native built-ins.
- Added fixed-root `lab_download` and `lab_upload` with a 1 MiB limit, 3072-byte
  chunks, SHA-256, exact task/file/chunk correlation, and terminal results.
- Added synthetic-basename policy, canonical handle checks, reparse/hardlink
  rejection, task-specific temporary files, no-replace commit, and JSONL audit.
- Extended the framed protocol to version 2 while retaining check-in,
  environment probe, CNG AES/HMAC, WinHTTP, marker/expiry, and one-task bounds.
- Added Python/C protocol tests, a Windows filesystem harness, and deterministic
  SRV19 setup, evidence-collection, and cleanup scripts.
- Added a separate `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` observer
  and debugger harness; no debugger behavior was added to the agent.
- Replaced copied documentation with variant architecture, build, protocol,
  threat model, validation, research, evidence, decision, and state records.

**OBSERVED:** 20 Python tests and the portable C protocol test passed; strict
MinGW builds produced PE32+ x86-64 artifacts; Mythic 0.6.0 imports and upload
task-creation hashing/bounds passed.

**NOT TESTED:** live Mythic installation/tasking, SRV19 execution, end-to-end
transfers, and Windows telemetry. SRV19 has no QEMU guest-agent channel, and no
credential path was used.
