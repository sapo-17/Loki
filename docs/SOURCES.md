# Source provenance

## Project-internal origin

Conan Transfer was developed from the earlier project-internal Conan 0.1.0
agent architecture. The earlier project is not part of the proposed public
repository. The variant retains its builder/translator boundary, C17 one-shot
lifecycle, framed protocol approach, Windows CNG/WinHTTP transport, marker
gate, and environment probe. Transfer-specific protocol messages, filesystem
confinement, integrity handling, audit, commands, and validation programs were
implemented within the laboratory project.

The operator confirmed ownership of the project-internal source and selected
BSD-3-Clause for the Conan Transfer repository. The complete grant and
copyright notice are in the root `LICENSE` file. The earlier Conan tree remains
outside the proposed public repository.

## Locally inspected research material

The development workspace contained **Windows Evasion Techniques — Offensive
Security Reference**, SHA-256:

```text
66a433523fef9334633ac15830444d5f25b7204aa1c2785e5110983306f8d37e
```

The document was inventoried locally. The selected research entry was
`IsDebuggerPresent / CheckRemoteDebuggerPresent`, section
`08 — Anti-Analysis`. The HTML source is not required by the agent and is not
included in the proposed public repository. See
[WINDOWS_RESEARCH.md](WINDOWS_RESEARCH.md) for the non-evasive study note.

The installed laboratory environment was also inspected locally for:

- Mythic payload and translation-container interfaces;
- `mythic-container==0.6.0` task, file, payload, and translation classes;
- Mythic `post_response.download` and `post_response.upload` behavior;
- the pre-existing local `conan:latest` offline builder contract.

No external endpoint was contacted during the final refactor, build, test, or
documentation review.

## Dependency licensing observed locally

The installed `mythic-container` 0.6.0 distribution reports `BSD3` metadata and
includes a BSD 3-Clause license file with copyright held by `its-a-feature`
(2023). The package is referenced in `requirements.txt`; its source is not
vendored in this repository.

No license file or source-level copyright/SPDX notice was found in the earlier
project-internal Conan tree. The operator confirmed ownership and authorized the
BSD-3-Clause grant for the derived Conan Transfer source. The local builder
image and compiled Windows artifacts remain excluded from the proposed public
file set; any future binary distribution requires a separate review of
toolchain runtime and image components.

## Upstream projects and primary references

- Mythic, source repository:
  <https://github.com/its-a-feature/Mythic>.
- Mythic documentation, **Translation Containers**, **Agent Message Format**,
  and **Initial Checkin**:
  <https://docs.mythic-c2.net/version-3.0/customizing/payload-type-development/translation-containers>,
  <https://docs.mythic-c2.net/version-3.0/customizing/payload-type-development/create_tasking/agent-side-coding/agent-message-format>,
  <https://docs.mythic-c2.net/version-3.0/customizing/payload-type-development/create_tasking/agent-side-coding/initial-checkin>.
- MythicMeta, **MythicContainerPyPi**, tag `v0.6.0`:
  <https://github.com/MythicMeta/MythicContainerPyPi/tree/v0.6.0>.
- Microsoft Learn, **IsDebuggerPresent function**:
  <https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-isdebuggerpresent>.
- Microsoft Learn, **CheckRemoteDebuggerPresent function**:
  <https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-checkremotedebuggerpresent>.
- Microsoft Sysinternals, **Sysmon**:
  <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>.
- MITRE ATT&CK, **T1622 — Debugger Evasion**:
  <https://attack.mitre.org/techniques/T1622/>.
- MITRE ATT&CK, **T1497.001 — Virtualization/Sandbox Evasion: System Checks**:
  <https://attack.mitre.org/techniques/T1497/001/>.

These references identify interfaces and research context. Upstream projects
and dependencies retain their own copyright and license terms.
