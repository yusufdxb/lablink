# Files workspace

![Files workspace: local and remote panes, one upload in the queue](screenshots/files.png)

Choose **Files** on a verified device, or choose a device on the **Files** page. Local and remote panes retain independent
paths, favorites and selection. Device identity remains `site/device` across
site switching, queued transfers and saved preferences. Onboarding, site
management, SSH setup and health checks use the existing LabLink workflow.

The menu of the device pane has **Upload files**, **Upload a folder** and
**Download selected to**, with native selection dialogs. Selected files and folders can also be dragged between
panes; desktop drops request confirmation before upload. Recursive transfers
include empty files and directories. The queue shows progress, verification,
completion and actionable failures. Cancellation stops future work; retry
starts a new transfer rather than resuming an incomplete file.

![Settings, Appearance](screenshots/settings.png)

Choose **Dark**, **Light** or **System** in Settings. The same
palette applies to navigation, device cards, onboarding, site management,
Files and transfer progress. Appearance and per-device browser preferences
are saved in the user state directory.

## Compatibility and trust

The GUI and daemon must be compatible LabLink builds and the daemon must
advertise the Files protocol. Unsupported daemons refuse remote Files access
with a visible error; local browsing remains available. Files uses the released
site-aware resolver and verified OpenSSH host pins, including every gateway.
A key shared by multiple tracked identities is refused for Files.

SFTP uses a fresh noninteractive OpenSSH connection, without forwarding or
reused control sockets. LabLink owns host verification and authentication;
the SFTP parser does not maintain a second SSH trust store. Unknown keys,
mismatches and unavailable authentication must be resolved through the normal
explicit trust and SSH setup workflow. Files never stores passwords or installs
credentials automatically.

## Conflicts, verification and limits

**Skip**, **Keep Both** and cancellation are supported for existing destinations.
File replacement and remote browser rename are refused. Verified bytes are
staged before publication and checked with SHA-256. Upload publication requires
the server's OpenSSH hardlink and fsync extensions.
Local publication uses capability-based directory access and no-clobber
operations. Recursive transfers are not transactional: completed siblings and
created directories can remain after a later failure.

An upload is written to a temporary file, `.lablink-transfer-<random>`, in the
destination folder, and read back and compared. Then the complete file gets its
real name in one step that never replaces an existing file, and the temporary
name is removed. This is a rename that works the same on every server: SFTP's
own rename may replace a file on some. Nothing hidden stays after an upload.

An upload that is cancelled or fails removes its temporary file at once. If the
connection is lost or the app is closed, the file is removed the next time you
open that device's files. For this LabLink keeps a small record on this
computer, in `files-uploads` in its state directory, from before the file is
created until it is gone. A file is removed only if there is a record of it and
it still has the owner, permissions and size it was given, or is the same file
as the finished upload. Otherwise it is left alone, and its record is renamed
to `.kept`. So is the temporary file of a finished upload whose real name is
gone, because it may be the only copy. An upload always starts again from the beginning. If the device was renamed in
LabLink, or a disk with the file was not mounted, the file can stay. Records that
cannot be used for a month, because the folder is gone, are dropped.

**Hidden files of versions before 0.4.6.** Those versions left the temporary
name after every upload, finished or not. LabLink does not remove them, because
it has no record of them. To list them on a device:

```bash
find ~ -xdev -type f -name '.lablink-transfer-*' -printf '%n names  %s bytes  %p\n'
```

`2 names` or more is a finished upload: the file is also there under its real
name, and removing the hidden name frees no space and loses nothing. `1 names`
is the only copy: an unfinished upload, or a finished one whose real name was
deleted or replaced since. Look at it before you remove it.
Local staging cleanup failures are visible in item diagnostics.
Cancellation or trust revocation cannot undo already acknowledged server writes
or publication. Trust is checked periodically and is not an instantaneous lease.

SFTP v3 cannot bind pathname checks atomically to file handles or publication.
A hostile same-UID remote writer can swap a source around OPEN or substitute a
stage after verification and before hardlink publication. Metadata and hash
rereads narrow these windows but do not guarantee snapshot integrity or path
containment against that actor. Local permissions and advisory locks likewise
do not constrain hostile same-UID or root namespace mutation. These limitations
are covered by deterministic reproduction tests and remain unresolved.

See [architecture](files/ARCHITECTURE.md), [security review](files/SECURITY_REVIEW.md)
and [tests](TESTING.md#files-workspace) for the lifecycle, threat boundary and tests.

Validation so far does not establish Wayland, physical storage
exhaustion, power-loss durability or accessibility support. Refer to actual
platform qualification before using those paths for critical data.
