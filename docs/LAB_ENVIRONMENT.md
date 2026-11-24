# Laboratory environment

## Purpose

Conan Transfer is designed only for an isolated, explicitly authorized virtual
laboratory. This document describes roles and controls, not a deployable network
configuration. It intentionally omits addresses, credentials, personal
identifiers, and management endpoints.

## Virtual machines

| System | Role | Required controls |
|---|---|---|
| Kali Linux | Runs Mythic, the payload service, translator, and offline Windows cross-build toolchain | Uses only locally available source, dependencies, and container images during the documented workflow |
| Windows Server 2019 x64 | Executes the one-shot agent and Windows validation programs | Contains only synthetic fixtures under the fixed laboratory directories; Microsoft Defender and available telemetry remain enabled |

## Network boundary

The two systems communicate through a dedicated private virtual segment. The
validated laboratory design has no forwarding, NAT, VPN path, or Internet
route. The Mythic HTTP profile must bind only to the isolated interface. Do not
publish Mythic, the callback listener, or a temporary management relay on an
external interface.

Stop testing if the target has an unexpected interface or default route, if the
callback resolves outside the private segment, or if isolation cannot be
verified.

## Windows filesystem boundary

The payload accepts only synthetic basenames and uses the compiled directory:

```text
C:\ProgramData\RedTeamLab\Transfer
```

The local audit file is:

```text
C:\ProgramData\RedTeamLab\Transfer\transfer-audit.jsonl
```

Validation helpers may use a separate `Validation` directory under the same
laboratory parent. Real user data, credentials, personal files, and production
content must not be placed in either directory.

## Operational prerequisites

Before a Windows run:

1. record a clean VM snapshot or equivalent recovery point;
2. verify the isolated NIC and absence of a default route;
3. verify that Defender and the intended event collection are enabled;
4. verify that the fixed transfer directory contains only reviewed synthetic
   fixtures;
5. record the payload hash, build expiry, and marker location without recording
   AES key material;
6. use a non-administrative laboratory account for normal execution;
7. queue only one bounded task for each one-shot payload run.

## Cleanup

After preserving sanitized hashes, task identifiers, timestamps, audit records,
and relevant event identifiers:

- remove the test PE, its exact build marker, temporary transfer files, and
  synthetic fixtures that are no longer required;
- restore the previous Sysmon configuration if a focused laboratory
  configuration was used;
- remove temporary validation media and close any temporary local relay;
- do not disable or uninstall Defender or Sysmon as part of cleanup.

The repository contains no credentials and does not define a production
installation procedure.
