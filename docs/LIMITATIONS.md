# Limitations

## Execution model

- The agent is x64 Windows only. It is built as a GUI-subsystem PE32+ executable
  and does not attach a console.
- There is no COFF/BOF loader, reflective PE loader, DLL plugin loader, or
  remote-process injection primitive.
- `shellcode_execute` is in-process, single-threaded from the agent's point of
  view, and waits indefinitely for the shellcode thread to return. Arbitrary
  shellcode can hang or exit the process.
- Shellcode receives no argument contract beyond the thread entry register
  state. The command does not pass a parameter block.
- The agent token, integrity level, and Windows version determine what
  shellcode can do.
- `exec` launches a native program with the agent token. It is not a privilege
  escalation primitive. stdin is `NUL`, so interactive programs are unsupported.
- `exec` captures merged stdout/stderr up to the per-task cap (default 4 MiB,
  maximum 16 MiB). Beyond the cap the child is drained but output is marked
  `truncated`.
- `exec` timeout (default 30 s, maximum 3600 s) terminates the direct child only;
  grandchildren are not tracked.
- `exec` output is decoded as UTF-8 when valid, otherwise as the OEM code page.
  Binary output is not preserved byte-for-byte in the C2 console.

## Persistence

- `persist` writes only the current user's
  `Software\Microsoft\Windows\CurrentVersion\Run` value. It executes at user
  logon, not before logon, and does not survive a different user's logon.
- It does not copy the executable to another path. Moving or deleting the
  executable breaks the Run value.
- It does not create a service, scheduled task, WMI subscription, or startup
  folder item.
- The agent ensures the Run value automatically at startup once the marker and
  compiled expiry checks pass. `persist install` is an idempotent manual
  trigger; `persist remove` deletes the value for the current process lifetime.

## Sleep mask

- The mask encrypts loaded image sections with RC4-drop768 and a random
  32-byte per-sleep key. This is obfuscation, not a cryptographic
  confidentiality boundary; RC4 is legacy and is used only as a fast stream
  cipher.
- The Foliage-inspired path creates a suspended worker and queues one APC
  pointing at the monolithic RX stub. It is not a full multi-APC Foliage port:
  splitting the stub would require a second non-encrypted worker stub so the
  worker never executes encrypted image code between APCs.
- A worker thread is created for each sleep cycle, which is observable and adds
  thread-creation telemetry.
- The key, context, stub, thread stack, heap objects, shellcode allocations, and
  WinHTTP handles are outside the encrypted regions. A second thread that tries
  to execute image code during the sleep window will fault; the agent applies
  the mask only after its own task thread has returned.
- The mask is not applied while shellcode is running; the agent waits for the
  shellcode thread first.
- The transformation changes section protections temporarily to RW. A process
  inspection during the sleep window can observe that state.
- It is not an EDR/AV bypass claim. Detection engineers should treat it as a
  memory-obfuscation behavior and test it accordingly.
- If the image contains an executable-and-writable section, initialization
  refuses to mask and falls back to a plain `Sleep`.

## File transfer

- The transfer root is selected at build time through the `transfer_root`
  build parameter. There is no per-task path, generic filesystem browser, or
  shell command in the transfer path.
- Only a plain ASCII basename is accepted. Unicode filenames and nested paths
  are rejected.
- Zero-byte files are rejected because the download flow requires at least one
  chunk.
- The practical size ceiling is the UINT32 chunk count at 65,000 bytes per
  chunk (about 279 TB). Filesystem, memory, and C2 capacity are the real limits.
- Uploads are no-replace: an existing destination fails with error 9. A
  separate delete/rename capability is not implemented.
- The local JSONL audit is optional evidence in the transfer root. It is not
  append-only, authenticated, or remotely protected.
- Hardlink and reparse-point checks reject those objects; this is deliberate
  but can reject legitimate lab fixtures.

## C2 and protocol

- One official Mythic HTTP C2 profile only. No proxy, no redirect, no domain
  fronting, no multiple C2 profiles.
- The build gate accepts private, loopback, link-local, `localhost`, or `.test`
  callback hosts. It rejects public addresses.
- The marker file and compiled expiry gate all network activity. An expired
  build cannot be revived by renewing the marker.
- The protocol is custom to this payload type and is not a universal Mythic
  agent protocol.
- Live Mythic tasking was exercised through the lab `midra-http` listener for
  check-in, probe, transfer, shellcode, persistence, and `exec` (cmd and
  PowerShell). Hostile/malformed live transport frames remain untested.

## Operational claims

- No privilege escalation, credential dumping, token theft, lateral movement,
  defense-product bypass, log tampering, or persistence beyond HKCU Run is
  implemented.
- The agent does not hide its process, service, registry value, network
  connection, or audit file from a defender.
- The sleep mask is not a substitute for a controlled lab and explicit rules of
  engagement.