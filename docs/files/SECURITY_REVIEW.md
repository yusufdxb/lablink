# Files security review

This document describes the implemented controls and the remaining Files/SFTP limits. A passing exploit-reproduction test proves a boundary failure; it is not evidence that the attack is mitigated. [TESTING.md](../TESTING.md#files-workspace) maps conclusions to named tests.

## Supported threat boundary

The local account, its configuration, pinned keys, programs and environment are trusted. Root and hostile processes running as the same local UID are not isolated by LabLink. Directory capabilities, private modes and advisory leases reduce accidental and persistent substitution risks, but do not provide conditional leaf mutation against that UID.

SSH authenticates the pinned remote endpoint. A compromised authenticated server can lie about attributes and bytes. Strong filesystem-integrity guarantees also require that untrusted processes cannot mutate selected remote source/destination entries or their ancestors during the transfer. This includes untrusted same-UID processes and other users granted parent-directory write authority. A mode-0600 staging file does not prevent an authorized directory writer from renaming its entry.

Within stable remote paths, Files protects existing destinations from intentional replacement, rejects persistent symlinks and unsupported publication servers, verifies copied bytes, and distinguishes incomplete, confirmed and uncertain publication. It does not provide race-free containment, original remote inode identity, immutable snapshots, atomic file replacement or crash-durable destination naming.

## Confirmed vulnerabilities

### Resolved: untrusted remote status messages in browsing errors

The original browsing worker used `to_string()`, allowing an authenticated SFTP server's arbitrary status message to reach the UI. A crafted browse/mkdir failure could display misleading text or bidi/control characters; no execution or SSH bypass was established.

Browsing now uses the same trusted status-based `user_message()` guidance as transfer errors. `browse_status_errors_hide_hostile_server_instructions` verifies that crafted status text, bidi and control characters are not rendered. This resolves the identified status-message path; it does not authenticate a remote filesystem.

## Reproduced design limitations

### Remote source-opening race

The download path checks the selected source with LSTAT, opens it by pathname, validates the path again and compares FSTAT attributes. SFTP v3 attributes do not contain inode/device identity, and OPEN has no no-follow or expected-object flag. A hostile writer can substitute a readable file/symlink around OPEN and restore the path before validation. Matching size, permissions, UID/GID and mtime allow the held substitute to pass checks and both SHA-256 reads.

Impact: unintended bytes can be downloaded and another remote-readable file can be disclosed to the client. The deterministic `documented_sftp_open_swap_restore_limit_is_reproduced` test demonstrates successful exploitation. Persistent symlink substitution is rejected by a separate test; that does not eliminate the swap-and-restore case.

Further pathname checks cannot establish the missing atomic identity condition. Ordinary SFTP cannot enforce the required property through the selected operations. Do not claim this race is fixed without a different trusted protocol/component or a changed filesystem trust boundary.

### Remote final-publication race

Uploads verify the original staging handle, then verify the staging pathname's contents and attributes. Publication uses `hardlink@openssh.com(oldpath, newpath)`. This extension accepts paths rather than a held source handle. A hostile writer can replace the staging pathname after content verification with a same-metadata substitute. A final LSTAT then matches and the wrong file is linked to the destination.

Impact: unintended bytes can be published with a successful transfer result. The deterministic `documented_sftp_last_path_swap_limit_is_reproduced` test demonstrates this behavior. The no-overwrite guarantee is separate: existing destinations remain protected by a compliant hardlink implementation.

Hashing or checking again narrows one window while creating another. Persistent substitutions detected before publication do not prove last-window containment. Retain the restriction against unsafe remote rename and file replacement.

### Removal of remote staging (changed in 0.4.6)

Until 0.4.5 nothing was ever removed on the server, because SFTP's REMOVE takes only a pathname and cannot be made conditional on the object that was checked. The price was a hidden second name after every upload, which kept the file's space in use after the file was deleted, and partial files after interrupted ones. The owner decided on 2026-12-28 that uploads have to clean up.

LabLink now sends REMOVE for a staging file under these conditions, all of them:

- This computer has a record of it, written before OPEN. In a running transfer that is the connection's own list, later a file in `files-uploads` (mode 0600 in a 0700 directory). A name, prefix or UUID is never enough, and no directory is searched. Files of older versions have no record and are not touched.
- OPEN with EXCLUDE was not refused by the server. If it was, whatever has the name is not ours and is forgotten.
- The path has no symlink in it and leads to a regular file that still has the owner, group and permissions the server reported right after creation and is not larger than the upload. If the creation was never confirmed, the file must be empty. If publication was requested, a file that shows the same attributes as the destination also counts, because the two names are the same file then and the other one stays.
- If the upload was acknowledged as complete, the file under its real name is still there. Otherwise this may be the only copy, and it is kept. The device is asked to write the new name to its disk (fsync) before the temporary one is removed.
- No check of the transfer ever found another content or another object at the path. Such a file is kept and never tried again.
- The device is the verified one, and the record is of the same device and account. The record of a running upload is locked, so another LabLink window leaves it alone.

What remains: somebody with the same account on the server can put another file at the random name between the check and REMOVE, with the same attributes. LabLink then deletes that file. The same holds for a later cleanup and a file of equal or smaller size. Such a writer can delete the file themselves, so this gives them nothing. Tests: `finished_uploads_leave_only_the_files_themselves`, `an_upload_cut_off_is_cleaned_up_later`, `a_record_never_deletes_what_somebody_else_put_there`, `the_only_copy_of_a_finished_upload_is_never_removed`, `remote_staging_collision_and_substitution_never_authorize_cleanup`, `same_metadata_remote_staging_substitution_is_refused`.

### Publication and cancellation ambiguity

After a publication request is dispatched, connection loss/cancellation can occur after the server committed but before the client observed the reply. The outcome is Uncertain. After acknowledged publication, cancellation/finalization failure retains the confirmed complete destination. Recursive jobs publish per file and are not rolled back as a transaction. Created folders and confirmed files can remain after later failure.

The UI must expose uncertainty and completed-file counts. A failed/cancelled job must not imply destination absence. Inspect the destination before retrying; never replace it automatically.

## Theoretical risks

| Risk | Prerequisites and impact | Guarantee boundary |
|---|---|---|
| Local check-to-rename/unlink races | A hostile same UID substitutes a leaf after an inode check; unrelated names could be published or deleted. | Local UID trusted; current tests prove persistent substitution handling, not conditional unlink. |
| Remote ancestor substitution | A writer mutates an ancestor between validation and an operation; reads/writes can target a different directory. | Remote directory paths are not pinned capabilities. Stable trusted path components required. |
| Coordinated edits across hash passes | Writer controls timings/content and makes both passes observe the same chosen stream. | Consistency checking is not an immutable snapshot or independently authenticated digest. |
| Crash after file fsync/publication | Local or remote host/storage loses directory updates after an acknowledged operation. | Parent-directory durability is not established by file fsync alone. |
| Revocation after final check | Trust changes after a successful guard check while a request is in flight. | Revocation stops subsequent work when observed, not effects already committed. |

These risks are source-derived gaps, not reproduced exploit claims unless a dedicated test demonstrates them.

## Coverage and observability gaps

- Local staging cleanup now reports inspection/refusal/removal failures through bounded item diagnostics. `interrupted_download_reports_failed_local_cleanup_without_deleting_foreign_entry` exercises an actual nonempty-directory removal failure and preserves the foreign entry. The reporter is attached after successful stage construction; a failure during construction can still retain a directory reported only through the construction error.
- Remote lifecycle diagnostics now distinguish creation-unconfirmed, acknowledged creation, publication-requested, published and publication-uncertain states. `lost_open_reply_reports_candidate_without_claiming_ownership_or_deleting` suppresses an actual HANDLE response after server creation and verifies worker diagnostics without deletion.
- `missing_destination_directories_fail_before_staging_or_publication` covers absent local and remote destinations.
- `lost_publication_reply_reports_uncertainty_with_complete_destination` suppresses the actual hardlink status reply after server commit. It proves Uncertain reporting while the complete destination remains.
- Unexpected process termination and post-crash recovery differ from controlled transport loss and child reaping tests.
- No remote cleanup operation exists. `remote_remove_denied_retains_successful_alias_without_cleanup_requests` proves retention on a server denying REMOVE, with a test-only denial probe. The implementation of cleanup issues no requests. This is deliberate refusal of unsafe cleanup, not successful cleanup or handling of an attempted cleanup failure.
- Actual GUI interactions, remote-storage crash behavior and platform-specific filesystem semantics require separate validation.

## Practical controls to retain

Files requires verified, unambiguous pinned identity and compatible daemon/Files protocol; a fresh SSH connection; periodic and per-boundary latched trust checks; exclusive random staging; regular-file restrictions; bounded chunks/trees/messages; byte and metadata verification; no-overwrite publication; explicit conflict decisions; refusal of file replacement; refusal of remote rename; removal of staging files only with a record and an unchanged identity; and explicit publication uncertainty.

Narrow fixes can improve diagnostics and input sanitization without changing these restrictions. They do not resolve the demonstrated remote source or publication races. Dependency advisory checks and release qualification remain separate gates; source-level Files review alone is insufficient for public release approval.
