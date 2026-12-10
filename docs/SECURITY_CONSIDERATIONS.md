# Security considerations

## Authorized boundary

Midra is a laboratory C2 agent for an isolated, explicitly authorized
environment. It is not intended for production hosts, third-party systems,
domain controllers, Internet-facing infrastructure, personal data, credentials,
or arbitrary files.

The build accepts one official Mythic HTTP profile with AESPSK
`aes256_hmac`, rejects public callback addresses, proxies, redirects, and
unsupported headers, and requires a build-specific marker and expiry check
before WinHTTP initialization.

## Filesystem confinement

The transfer root is selected at build time and compiled into the payload. A
task supplies only a plain ASCII basename; the Python task layer and the
Windows agent validate it independently. The policy rejects path separators, drive qualifiers, alternate
data streams, wildcards, control characters, reserved device names, `.`/`..`,
and trailing dots or spaces.

Windows adds:

- opening the root as a directory and rejecting a reparse-point root;
- retaining root/file handles without delete sharing during critical
  operations;
- rejecting directories, reparse points, hardlink counts other than one, and
  final paths that do not exactly match root plus basename;
- rejecting zero-byte downloads (the streaming flow requires a chunk);
- private, task-specific temporary files with `CREATE_NEW`;
- no-replace commit with `MoveFileExW`;
- deleting an incomplete upload's owned temporary file;
- never launching, loading, or interpreting transferred content.

The default root is:

```text
C:\ProgramData\Midra\Transfer
```

The local JSONL audit is optional evidence and is neither authenticated nor
append-only. A final audit failure after an upload commit can leave the
destination retained while the task reports an error.

## Integrity and protocol controls

File transfer and shellcode delivery use 65,000-byte numbered chunks inside a
65,536-byte frame ceiling. Downloads hash bytes read and sent. Uploads and
shellcode carry a tasking-layer size and SHA-256; the agent requires exact byte
count and digest before commit or execution. File UUID, task UUID, chunk number,
total chunks, and terminal result are correlated.

The C2 envelope uses the configured AES-256-CBC + HMAC-SHA256 contract. This
protects messages in transit but does not make the endpoint trustworthy.
Per-payload AES material and the marker token are embedded in the PE and can be
recovered by anyone who obtains it.

## Shellcode

`shellcode_execute` is in-process only. The agent allocates RW memory, verifies
the blob, changes it to RX, flushes the instruction cache, creates a thread, and
waits. It does not allocate RWX, inject into another process, or parse PE/COFF
metadata.

Arbitrary shellcode runs with the agent token and can read agent secrets, alter
state, exit the process, hang, or create threads. The agent cannot contain those
effects. The operator must task only reviewed blobs on an authorized host.

## Native exec

`exec` is a generic native program launcher, not a shell implemented inside
the agent. It accepts an absolute program path or a bare name resolved by the
Windows search path, plus optional flags and a command. It intentionally uses
`CREATE_NO_WINDOW` and `SW_HIDE`, a merged stdout/stderr pipe, an explicit
handle list, and `NUL` stdin. Only the direct child is timed out and
terminated; descendants are not tracked.

Because the operator can supply an arbitrary program path, `exec` widens the
tasking surface compared with the root-scoped transfer commands. It runs with the
agent token and does not add privilege, credential, or injection capability.
Use it only against the authorized lab host and only with commands whose
output and side effects are understood.

## Persistence

At startup, after the marker and compiled expiry checks pass, the agent
ensures the current user's `Software\Microsoft\Windows\CurrentVersion\Run`
value named `Midra` points to the current executable. The operation is
idempotent and compares the existing value before writing. It requires no
elevation and creates no service, scheduled task, or WMI subscription. It
executes at user logon, not before logon. `persist remove` deletes the value
for the current process lifetime; a later valid start can re-create it.

## Sleep mask

The idle mask encrypts loaded image sections with RC4-drop768 using a random
32-byte per-sleep key via a copied RX stub, then restores the original
protections on wake. The key, context, stub,
stack, heap, and WinHTTP handles remain outside the encrypted regions. This is
memory obfuscation, not a cryptographic boundary and not an EDR/AV bypass
claim. Detection engineering should treat it as an observable behavior.

The Foliage-inspired path creates a suspended worker, queues one APC pointing
at the RX stub, resumes into an alertable wait, and signals the main thread on
completion. It does not implement a full multi-APC chain, does not encrypt
heap/stack, and does not hide the worker thread or the APC. Thread creation and
APC delivery are observable telemetry.

## Microsoft Defender and telemetry

The project does not disable, exclude, or blind Defender, Sysmon, or event
logging. Useful correlation sources include:

- Mythic task creation, delivery, chunk, and result records;
- `midra-audit.jsonl`;
- independent SHA-256 values at both endpoints;
- Sysmon process/network/file/registry events covered by the installed policy;
- Security 4688 when process-creation auditing is enabled;
- Defender Operational and protection-history records.

## Intentionally absent capabilities

The project contains no interactive shell, generic filesystem browser,
COFF/BOF loader, reflective PE loader, DLL plugin loader, remote-process
injection, privilege escalation, credential access, driver, security-control
bypass, or anti-forensics. `exec` launches a native program but does not
implement an interactive shell. `supports_dynamic_loading` remains false.