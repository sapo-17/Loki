# Sources and references

These references identify documented interfaces and public research context.
No third-party source is vendored. Implementations in this repository are
original unless a file states otherwise.

## Microsoft documentation

- **PE Format** — image headers, sections, characteristics, and protection
  semantics used by the sleep-mask section walker:
  <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format>.
- **WinHTTP** — sessions, connections, requests, timeouts, redirects:
  <https://learn.microsoft.com/en-us/windows/win32/winhttp/winhttp-sessions-overview>.
- **CNG** — AES-CBC, HMAC-SHA256, SHA-256, and random generation:
  <https://learn.microsoft.com/en-us/windows/win32/seccng/cng-portal>.
- **VirtualAlloc / VirtualProtect / CreateThread / FlushInstructionCache** —
  in-process execution and image protection transitions:
  <https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc>,
  <https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect>,
  <https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createthread>.
- **Registry Run keys** — per-user startup behavior:
  <https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys>.
- **File paths and reparse points** — `GetFinalPathNameByHandleW`,
  `FILE_FLAG_OPEN_REPARSE_POINT`, `MoveFileExW`:
  <https://learn.microsoft.com/en-us/windows/win32/api/fileapi/>.

## Mythic

- Mythic documentation and container API:
  <https://docs.mythic-c2.net/>.
- Mythic translation containers and `mythic-container` 0.6.0:
  <https://github.com/its-a-feature/Mythic>.
- Official HTTP C2 profile parameters and AESPSK behavior:
  <https://github.com/MythicC2Profiles/http>.

## Sleep-mask research context

The implementation is an original section-level RC4-drop768 mask with a
copied RX stub and a per-sleep 32-byte key. The following public research
informed the concept of encrypting process memory
during sleep and restoring it on wake; no code was copied:

- C5pider, **Ekko** — sleep obfuscation with `NtContinue` and RC4:
  <https://github.com/Cracked5pider/Ekko>.
- C5pider, **Foliage** — timer/APC-based sleep obfuscation:
  <https://github.com/Cracked5pider/Foliage>.
- **Windows evasion techniques reference** — a local category reference used
  during the project's analysis; it is not redistributed in this repository.

The local reference document is not an authorization to implement every
technique it describes. This project intentionally omits COFF/BOF loading,
reflective PE loading, DLL plugins, injection, and EDR/AV bypass.

## MITRE ATT&CK

- T1547.001 — Registry Run Keys / Startup Folder:
  <https://attack.mitre.org/techniques/T1547/001/>.
- T1055 — Process Injection (only the in-process execution concept is relevant;
  the agent does not inject into another process):
  <https://attack.mitre.org/techniques/T1055/>.
- T1497.001 — Virtualization/Sandbox Evasion: System Checks:
  <https://attack.mitre.org/techniques/T1497/001/>.

## Licenses

The repository's own license is in [LICENSE](../LICENSE). Referenced projects
and documentation retain their own terms. No third-party code is included.