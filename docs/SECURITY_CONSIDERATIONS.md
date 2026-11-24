# Security considerations

## Authorized boundary

Conan Transfer is restricted to an isolated educational laboratory containing a
Kali/Mythic VM and an authorized Windows Server 2019 VM. It is not intended for
production hosts, domain controllers, Internet-facing infrastructure, personal
data, credentials, or arbitrary files.

The build configuration accepts one official Mythic HTTP profile and rejects
public callback addresses, proxies, redirects, unsupported custom headers, and
unsupported encryption settings. The payload also requires a build-specific
marker and expiry check before WinHTTP initialization.

## Filesystem confinement

The transfer root is compiled into the payload and cannot be supplied by a
task. Tasks carry only a restrictive synthetic basename. The Python command
layer and Windows agent validate that basename independently.

Windows handling adds the following controls:

- open the root as a directory and reject a reparse-point root;
- retain root/file handles without delete sharing during critical operations;
- reject directories, reparse points, hardlink counts other than one, and final
  handle paths that do not exactly match root plus basename;
- reject empty files and files over 1 MiB;
- use task-specific temporary files and `CREATE_NEW` for upload;
- commit uploads by rename without replacing an existing destination;
- delete an incomplete upload's owned temporary file;
- never launch, load, or interpret transferred content.

The software cannot prove that content is genuinely synthetic. Operator review,
fixed naming, and the isolated test procedure remain part of the control.

## Integrity and protocol controls

Both directions use 3072-byte numbered chunks and bounded protocol frames.
Download hashes cover bytes read and sent. Upload tasking includes the source
size and SHA-256; the agent requires exact byte count and digest before commit.
File UUID, task UUID, chunk number, total chunks, and terminal result are
correlated.

The Mythic transport uses the configured AES256-HMAC contract. This protects the
message envelope but does not make the endpoint trustworthy. Per-payload AES
material and the marker token are embedded in the PE and can be recovered by
someone who obtains it.

## Audit

The local JSONL audit records task UUID, operation, validated basename, status,
bytes, digest when successful, and error code. It is useful for correlation but
is neither authenticated nor append-only. A sufficiently privileged local user
can alter or remove it. Audit failure is reported by the command; if a final
audit append fails after an upload has already been committed, the destination
is retained and the task reports an error.

## Microsoft Defender and telemetry

A historical laboratory review found no Defender detection or block event in
the exported interval; only health/intelligence-maintenance event IDs were
reported. That is a narrow observation, not proof that Defender did not scan the
files and not a guarantee for another build or configuration.

Useful correlation sources include:

- Mythic task creation, delivery, chunk, and terminal-result records;
- `transfer-audit.jsonl`;
- independent SHA-256 values at both endpoints;
- Sysmon process creation/termination, network connection, and file creation
  events when covered by the installed policy;
- Security 4688 when process-creation auditing is enabled;
- Defender Operational and protection-history records.

No Defender exclusion, policy change, telemetry blinding, or bypass is part of
the project.

## Intentionally absent capabilities

The project contains no shell, arbitrary path interface, file execution,
persistence, privilege escalation, credential access, process injection,
driver access, security-control bypass, executable-memory loader, COFF parser,
Beacon API, or BOF support. `supports_dynamic_loading` remains false.
