# Native transfer commands

Conan Transfer 0.1.0 implements `lab_download` and `lab_upload` as native,
statically linked commands. They are not Beacon Object Files and do not use a
COFF loader. Both commands operate on one non-empty synthetic file, use the
fixed Windows transfer root, and enforce a 1 MiB maximum.

## Shared filename policy

The Python task layer and Windows agent independently require an ASCII basename
that:

- is at most 64 bytes;
- starts with `synthetic-`;
- continues with an alphanumeric character;
- contains only alphanumeric characters, `.`, `_`, or `-` after that prefix;
- ends in `.txt` or `.bin`;
- never contains `..`.

Directories, drive-qualified paths, alternate data streams, separators, and
Unicode names are rejected. The task never supplies a directory.

## `lab_download`

### Purpose

Transfer one synthetic file from the fixed Windows directory to Mythic for
retrieval in the authorized Kali environment.

### Parameter

| Name | Mythic type | Contract |
|---|---|---|
| `filename` | `String` | Synthetic basename only; plain command-line or JSON argument input is accepted by the task parser |

Example task syntax:

```text
lab_download synthetic-report.txt
```

### Agent validation and execution

1. The Mythic command validates the basename before creating tasking.
2. The agent validates it again before filesystem access or audit interpolation.
3. The agent opens the compiled root and rejects a reparse-point root.
4. It opens the named child, then rejects directories, reparse points,
   hardlink counts other than one, path mismatches, empty files, and files over
   1 MiB.
5. It registers the download with Mythic and sends numbered chunks of at most
   3072 bytes.
6. It calculates SHA-256 while reading the exact bytes sent.
7. It posts a terminal result with status, byte count, SHA-256, filename, and
   numeric error code.

A successful chunk acknowledgement is not task completion. Completion requires
the terminal result acknowledgement.

## `lab_upload`

### Purpose

Transfer one synthetic file selected in Mythic to a new file in the fixed
Windows directory.

### Parameters

| Name | Mythic type | Contract |
|---|---|---|
| `file` | `File` | Existing Mythic file selected through the file picker |
| `filename` | `String` | Synthetic destination basename only |

The command expects JSON arguments produced by the Mythic file picker. Its help
form is:

```text
lab_upload -file <Mythic file> -filename synthetic-output.bin
```

### Task creation and agent execution

1. The payload service retrieves the selected Mythic file.
2. It rejects missing content, empty content, and content over 1 MiB.
3. It records the exact size and SHA-256 in tasking.
4. The agent revalidates the destination basename and expected size.
5. It creates a task-specific temporary file with `CREATE_NEW`, without sharing,
   under the fixed root.
6. It requests numbered 3072-byte Mythic chunks and verifies file UUID, stable
   chunk total, ordering, chunk lengths, and declared byte count.
7. It calculates SHA-256 while writing. Size and hash must match tasking.
8. It flushes and renames the temporary file to the final basename without
   replacement. An existing destination causes failure.
9. It posts the same terminal result schema used by `lab_download`.

Failed or incomplete uploads remove only the temporary file owned by that task.
Transferred files are never executed.

## Audit and error reporting

Each operation attempts a `started` record and a final `success` or `error`
record in `transfer-audit.jsonl`. Records include the task UUID, fixed operation
and status strings, validated basename, byte count, SHA-256 when successful,
and numeric error code.

| Code | Meaning |
|---:|---|
| 0 | none |
| 1 | filename rejected |
| 2 | transfer root rejected |
| 3 | open/create failure |
| 4 | unsupported file type |
| 5 | link or canonical-path check failed |
| 6 | size outside the allowed range |
| 7 | local I/O failure |
| 8 | size or SHA-256 integrity failure |
| 9 | destination already exists |
| 10 | audit write failure |
| 11 | protocol or correlation failure |

The audit is local evidence, not an authenticated or append-only security log.
See [SECURITY_CONSIDERATIONS.md](SECURITY_CONSIDERATIONS.md) for residual risks.
