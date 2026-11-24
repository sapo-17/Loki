# Threat model

## Scope and objective

Conan Transfer operates only between the authorized Kali/Mythic VM and Windows
Server 2019 VM on a private, non-forwarded virtual segment. It moves
purpose-built synthetic files through one fixed Windows directory. It is not a
general file manager and is not intended for a Domain Controller, production
host, Internet route, personal data, credentials, or arbitrary filesystem
content.

## Assets and failure modes

| Asset | Failure mode |
|---|---|
| SRV19 filesystem | traversal, reparse-point escape, hardlink escape, overwrite, partial file |
| Synthetic file integrity | truncation, reordering, corruption, wrong Mythic file |
| Laboratory isolation | callback routed or bound outside the private segment |
| Task evidence | registration/chunk activity mistaken for completed execution |
| Audit trail | malformed filename injection, missing final record, local tampering |
| Payload secrets | embedded per-payload AES key recovered from the PE |

## Controls

- The builder compiles a fixed root, limit, and audit filename; no task can
  supply a directory.
- Both the Python task layer and C agent enforce the same restrictive basename
  grammar. C validates again before logging.
- Root and child handles are checked for reparse points. Final handle paths must
  equal canonical root plus exact basename. Hardlink count must be one.
- Open handles deny delete sharing during each transfer, reducing rename/swap
  races.
- Upload uses a task-UUID temporary file, `CREATE_NEW`, no sharing, exact byte
  count, streaming SHA-256, flush, and a no-replace atomic rename.
- Download fixes file size before registration, reads exact chunks, and hashes
  the bytes sent.
- Mythic file UUID, chunk number, total chunks, size, and terminal hash are
  correlated and bounded.
- Empty and >1 MiB files are rejected. Transferred files are never launched.
- Start/success/error records use fixed operation/status strings and validated
  basenames.
- Marker/expiry, one-task execution, private callback validation, AES/HMAC,
  disabled redirects/proxy, and bounded WinHTTP timeouts are inherited.
- There is no shell, dynamic loading, BOF/COFF support, executable memory,
  persistence, elevation, injection, AMSI/ETW modification, or driver access.

## Residual risk and limitations

- The software cannot determine whether file contents are genuinely synthetic.
  Naming, fixed root, test procedure, and operator review provide that boundary.
- Rejecting all files with more than one hardlink is conservative and may deny a
  legitimate test file.
- The JSONL audit is local evidence, not an append-only or authenticated log. A
  sufficiently privileged user can alter it.
- If the final audit append fails after an upload rename, the file remains but
  the task reports an error. This avoids deleting a committed destination after
  ownership has changed.
- The marker is an administrative guard, not authentication. The AES key and
  marker token are recoverable from the PE.
- Standard Mythic check-in still sends host, user, domain, process, PID,
  integrity level, OS build, and local IP addresses.
- A process with permission to modify the fixed directory can race by creating
  an existing destination, causing a safe denial of service.
- Historical end-to-end results predate the structural refactor. The refactored
  PE has not been executed through live Mythic on Windows Server 2019.

## Stop conditions

Stop before execution if SRV19 is not the target, the VM has a routed/NAT/VPN
path, the callback is not bound only to the isolated interface, the snapshot or
recovery point is absent, Defender/Sysmon state is unknown, the build/marker is
invalid, the fixed directory contains non-synthetic data, unexpected identity
or content appears, or any requested action would require persistence,
elevation, defense bypass, or a generic filesystem path.
