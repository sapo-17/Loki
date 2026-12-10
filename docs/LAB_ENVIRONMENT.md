# Laboratory environment

## Purpose

Midra is designed only for an isolated, explicitly authorized virtual
laboratory. This document describes roles and controls, not a deployable
network configuration. It omits addresses, credentials, personal identifiers,
and management endpoints.

## Virtual machines

| System | Role | Required controls |
|---|---|---|
| Kali Linux | Runs Mythic, the payload service, and translator | First service build pulls the pinned public Python base, Debian packages, and `mythic-container`; a fully offline lab must pre-populate those layers |
| Windows Server 2019 x64 | Executes the persistent agent and Windows validation programs | Contains only reviewed test files under the configured laboratory directories; Microsoft Defender and available telemetry remain enabled |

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

The current lab build uses the default compiled directory:

```text
C:\ProgramData\Midra\Transfer
```

A custom build can select another absolute local directory through the
`transfer_root` build parameter; see [BUILD.md](BUILD.md).

The local audit file is:

```text
C:\ProgramData\Midra\Transfer\midra-audit.jsonl
```

Validation helpers may use a separate `Validation` directory under the same
laboratory parent. Real user data, credentials, personal files, and production
content must not be placed in either directory.

## Operational prerequisites

Before a Windows run:

1. record a clean VM snapshot or equivalent recovery point;
2. verify the isolated NIC and absence of a default route;
3. verify that Defender and the intended event collection are enabled;
4. verify that the configured transfer directory contains only reviewed fixtures;
5. record the payload hash, build expiry, and marker location without recording
   AES key material;
6. use a non-administrative laboratory account for normal execution unless the
   test explicitly requires elevation;
7. task one operation at a time while validating a new build.

## Persistent agent notes

- The agent stays resident and polls with the configured interval/jitter.
- On marker/expiry failure it enters a dormant masked-sleep loop and makes no
  C2 request.
- Midra ensures the current user's Run value automatically when the marker and
  compiled expiry checks pass. It executes at logon, not before logon.
  `persist install` is an idempotent manual trigger and `persist remove`
  deletes the value.
- `shellcode_execute` runs arbitrary code in the agent process; review the blob
  and use a snapshot before execution.
- The sleep mask changes image-section protections during idle periods; keep
  the test host isolated and monitor it as part of the exercise.

## Cleanup

After preserving sanitized hashes, task identifiers, timestamps, audit records,
and relevant event identifiers:

- `persist remove` or delete the `Midra` Run value;
- stop the agent process;
- remove the test PE, build marker, temporary transfer files, validation
  binaries, and fixtures that are no longer required;
- restore the previous Sysmon configuration if a focused laboratory
  configuration was used;
- remove temporary validation media and close any temporary local relay;
- do not disable or uninstall Defender or Sysmon as part of cleanup.

The repository contains no credentials and does not define a production
installation procedure.