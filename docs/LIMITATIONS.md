# Limitations

## Compatibility

| Area | Verified or expected state |
|---|---|
| Target | Windows Server 2019 x64 was used for historical laboratory testing |
| Current refactor | Strictly cross-compiled as PE32+ x86-64; not rerun on SRV19 |
| Mythic | Historical integration used CLI 3.4.0.61, server 3.4.36, and `mythic-container==0.6.0` |
| Other Windows versions | Not verified |
| Other Mythic or `mythic-container` versions | Not verified |
| Architectures other than x86-64 | Not supported or verified |

## Functional limits

- The process checks in, polls for at most one task, executes at most one
  built-in command, reports a terminal result, and exits.
- Each transfer handles one non-empty file no larger than 1 MiB.
- Filenames must match the documented synthetic basename policy.
- The Windows root and audit filename are compile-time constants.
- `lab_upload` never replaces an existing destination.
- `lab_download` rejects multiply linked files, which may conservatively reject
  a legitimate fixture.
- No resume, compression, directory traversal, directory transfer, or partial
  transfer recovery is implemented.
- The program cannot classify file sensitivity or prove that content is
  synthetic.

## Security and evidence limits

- Local JSONL audit data is not tamper-resistant.
- The marker is an administrative guard, not authentication.
- The payload contains its per-build marker token and AES material.
- Standard Mythic check-in transmits host, user, domain, process, PID,
  integrity, OS build, and local IP information to the authorized Mythic
  instance.
- A successful build does not prove live task delivery, Windows execution,
  endpoint integrity, or telemetry collection.
- Historical end-to-end results predate the structural refactor; a current
  Windows/Mythic regression run remains **NOT TESTED**.
- The historical Defender review covered one exported interval and cannot prove
  the absence of scanning or future detection.

## Build and distribution limits

The Dockerfile intentionally reuses an existing local `conan:latest` builder
image and performs no package installation. It is therefore an offline lab
contract, not a self-bootstrapping public build environment. Replacing or
pulling an image with that mutable tag is not equivalent to the verified setup.

Repository source is licensed under BSD-3-Clause. That license does not
relicense Mythic, `mythic-container`, the local builder image, MinGW runtime
components, or other external dependencies. Binary redistribution requires a
separate dependency and runtime-license review.

## Capabilities not implemented

The original agent has no COFF/BOF execution mechanism, and Conan Transfer does
not add one. It also intentionally omits generic filesystem access, shell
execution, transferred-file execution, persistence, privilege escalation,
credential collection, injection, evasion, telemetry modification, and security
product bypass.
