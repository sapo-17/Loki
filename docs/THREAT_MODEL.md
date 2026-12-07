# Threat model

## Scope

Authorized, isolated laboratory. The operator controls the Mythic server, the
payload build, the marker file, and the Windows test host. The agent is not
intended for third-party systems.

## Assets

- The agent's AES/HMAC key and callback configuration.
- Tasking and result payloads, including shellcode bytes and file content.
- The C2 session, marker token, and build/expiry window.
- The host filesystem under the configured transfer root.
- The current user's Run key value when persistence is installed.

## Capabilities in scope

- Persistent HTTP C2 with check-in, batched tasking, and reconnect.
- Native file transfer with streaming, SHA-256, canonical path checks, and
  no-replace upload.
- In-process x64 shellcode execution with RW→RX protections and exit-code
  reporting.
- Native `exec` process launch without a console window, with merged output,
  per-task timeout, and output cap.
- Automatic current-user Run-key persistence after the marker/expiry gate.
- Image-section RC4-drop768 sleep mask through a copied RX stub on a
  Foliage-inspired APC worker.
- Read-only environment probe.

## Explicitly out of scope

- COFF/BOF loading, reflective PE loading, DLL plugins, and module stomping.
- Process injection, APC injection, thread hijacking, and remote mapping.
- Interactive shell, generic filesystem access, credential access, privilege
  escalation, lateral movement, and driver use. `exec` is a native program
  launcher, not an interactive shell.
- Service, scheduled-task, WMI, COM-hijack, or startup-folder persistence.
- AMSI/ETW modification, Defender exclusions, and defense-product bypass.
- Log deletion or anti-forensics.

## Trust boundaries and controls

1. **Build gate.** The build accepts only private/loopback/link-local or
   `localhost`/`.test` callbacks and requires AESPSK `aes256_hmac`.
2. **Marker/expiry gate.** No network request occurs before the marker and
   compiled time window validate. On failure the agent enters a dormant masked
   sleep loop instead of a one-shot exit.
3. **C2 envelope.** Mythic's HTTP profile supplies AES-256-CBC and HMAC-SHA256.
   The inner protocol parser rejects malformed lengths, versions, kinds,
   trailing data, and bodies over 65,536 bytes.
4. **Transfer policy.** Only a plain ASCII basename is accepted. Canonical root
   and file checks reject traversal, reparse points, hardlinks, and non-regular
   children. Uploads use a private temporary file, integrity check, flush, and
   no-replace commit.
5. **Shellcode policy.** The operator must explicitly upload and task a blob.
   The agent verifies the SHA-256 supplied by the tasking layer, writes RW,
   changes to RX, and executes in its own process. No remote injection.
6. **Exec policy.** The operator supplies an explicit program, optional flags,
   and command. `CreateProcessW` uses `CREATE_NO_WINDOW`, hidden window state,
   a merged pipe, an explicit handle list, and `NUL` stdin. Only the direct
   child is timed out and terminated.
7. **Persistence policy.** Only the current user's Run value is written, and
   only when the operator issues `persist install`. No elevation or service.
8. **Sleep policy.** Idle image sections are RC4-drop768 masked and restored
   through a copied RX stub on a suspended worker driven by one APC. The agent
   does not mask while arbitrary shellcode runs.

## Residual risks

- **Arbitrary code.** Shellcode has the agent's token and can read the agent's
  keys, contacts, and tasking, or crash/hang the process.
- **Token scope.** Running as an administrator or SYSTEM gives shellcode and
  file commands corresponding rights.
- **Sleep mask is not encryption at rest.** The key and context are in process
  memory; the mask only changes idle image bytes.
- **Persistence visibility.** The Run value is visible to the user and to
  registry-aware tooling. It survives logoff/logon but not executable removal.
- **Transfer audit.** The JSONL audit is local evidence, not an authenticated
  log, and may disclose task metadata.
- **Result integrity.** Terminal results are inside the C2 envelope; there is no
  independent signature from the agent.
- **Marker secrecy.** Anyone who can read the build can obtain the marker token;
  the gate enforces lab scope, not cryptographic authorization.
- **Build configuration.** Generated `loki_config.h` contains the AES key and
  must never be committed or published.
- **Live C2.** End-to-end check-in, probe, transfer, shellcode, and persistence
  were exercised through the lab HTTP listener. Hostile/malformed transport
  frames remain outside the test set.

## Detection surfaces

Defenders and lab observers can look for:

- WinHTTP process/network behavior and periodic HTTPS/HTTP POSTs.
- A GUI-subsystem process with no console and a per-user Run value.
- File writes under the configured transfer root and the JSONL audit.
- RW→RX allocations and a thread whose start address is not backed by an image.
- Temporary RW image sections, a suspended worker thread, APC delivery, and a
  separate RX stub during idle sleep.
- The marker file and build/expiry metadata.

These surfaces are documented as observable behavior, not as evasion advice.