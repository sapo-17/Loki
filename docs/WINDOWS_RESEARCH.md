# Windows security research note

## Source inventory

The local source is `../../windows-evasion-techniques.html`, title **Windows
Evasion Techniques — Offensive Security Reference**, SHA-256
`66a433523fef9334633ac15830444d5f25b7204aa1c2785e5110983306f8d37e`.
It contains 62 entries in 10 categories:

| Category | Techniques |
|---|---:|
| Direct & Indirect Syscalls | 6 |
| API Unhooking & Telemetry Blinding | 6 |
| Process Injection | 11 |
| Memory & Sleep Obfuscation | 8 |
| Payload Encryption & Obfuscation | 6 |
| PE Manipulation | 5 |
| Callback-Based Execution | 6 |
| Anti-Analysis | 7 |
| Living Off the Land (LOLBins) | 6 |
| Bring Your Own Vulnerable Driver (BYOVD) | 1 |

The selected entry is **IsDebuggerPresent / CheckRemoteDebuggerPresent**, in
section **08 — Anti-Analysis**, HTML lines 753–765. The local description says
that `IsDebuggerPresent` reads the PEB `BeingDebugged` state and
`CheckRemoteDebuggerPresent` queries process debug-port state; malware may alter
behavior when a debugger is found.

## Why this technique

It is relevant to Windows Server 2019, uses stable documented user-mode APIs,
and can be studied without loading code, modifying security controls, injecting
into another process, or implementing evasion. A transparent observer can report
the two Boolean results while keeping `behavior_changed=false`.

This research is deliberately separate from the file-transfer agent. The agent
does not call the observer and does not branch on its output.

## Mechanism and compatibility

`IsDebuggerPresent` asks whether the calling process is being debugged.
`CheckRemoteDebuggerPresent` accepts a process handle; despite its name, it can
query the current process, which is how the observer uses it. The implementation
relies on Windows APIs rather than hard-coded PEB offsets, so x64 layout details
remain inside the operating system contract.

Expected SRV19 compatibility: both APIs are available on Windows Server 2019.
The controlled harness creates the observer as its own child with
`DEBUG_ONLY_THIS_PROCESS`; it does not attach to an unrelated process and should
not require `SeDebugPrivilege` under the same standard-user session.

Limitations and version considerations:

- protected processes and cross-user attachment have additional access rules;
  this test does neither;
- debugger state can change between the two API calls, so they are observations,
  not a synchronization primitive;
- EDR hooking or compatibility layers may affect direct API telemetry;
- the experiment says nothing about kernel debugging, hardware breakpoints, or
  the other anti-analysis entries in the source;
- a positive flag proves debugger attachment, not malicious intent.

## Harmless simulation

Artifacts:

- `debug_observer.exe`: calls both APIs, prints one JSON object, always reports
  `behavior_changed:false`, and performs no alternate action;
- `debug_harness.exe`: starts only the supplied child under
  `DEBUG_ONLY_THIS_PROCESS`, forwards child stdout/stderr, and exits with the
  child status.

Procedure on SRV19 from the validation directory as a standard laboratory
account:

```powershell
.\debug_observer.exe
.\debug_harness.exe .\debug_observer.exe
```

Expected baseline JSON has both debugger fields false. Expected harness JSON
has debugger presence true. Both outputs must retain
`"behavior_changed":false`; process exit must remain zero. This is observation,
not bypass or debugger evasion.

**HISTORICAL OBSERVATION:** both programs returned exit code 0 on Windows Server
2019. The standalone observer reported both debugger fields false; the harnessed
observer reported both fields true. Both retained `behavior_changed:false`.
The programs cross-compiled after the structural refactor but were not rerun on
Windows during the final review.

## Observable behavior and detection

| Source | Expected evidence | Limitation |
|---|---|---|
| Observer JSON | two API results plus `behavior_changed=false` | application self-report |
| Sysmon Event 1 | harness and observer process creation, parent/child relation | no API-call detail |
| Sysmon Event 5 | both process terminations | no API-call detail |
| Security Event 4688 | process creation when process auditing is enabled | policy-dependent |
| EDR/API telemetry | calls to `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, or underlying process-information query | product/configuration-dependent |

Sysmon alone cannot prove that either API was called. Detection should combine
process lineage, command line, signed/hashed test artifacts, observer JSON, and
any available API telemetry. A production rule should avoid treating debugger
checks alone as malicious; correlate with suspicious follow-on behavior. This
simulation intentionally has none.

## ATT&CK mapping

MITRE ATT&CK technique **T1622 — Debugger Evasion** is the pertinent behavioral
reference: <https://attack.mitre.org/techniques/T1622/>. The mapping describes
the malicious behavior class; this laboratory observer implements only the
measurement prerequisite and never evades, exits early, sleeps, decrypts, or
changes execution based on the result.
