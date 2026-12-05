# Investigator completion design and decisions

**Proposed design · 2026-12-05.** This record describes how to finish the approved Linux and
Windows investigator. Each section gives the implementation path and the evidence a reviewer
needs to close it. The [roadmap](../investigator-roadmap.md) and
[Linux capability ledger](../linux-capabilities.md) own delivery status.

## Starting point and delivery order

| Work | Starting point | Next deliverable |
|---|---|---|
| Saved cases | Linux verify, rebuild and terminal review merged in [#75](https://github.com/iamb4uc/opsforge/pull/75) at `310caa4`. The signed [v0.7.0 release](https://github.com/iamb4uc/opsforge/releases/tag/v0.7.0) predates that merge. | Finish Windows review in [#76](https://github.com/iamb4uc/opsforge/pull/76). Its native CI passed on `6a18b6b`. Run the same gates on the revision submitted for merge. |
| Linux evidence and findings | Collectors, 15 operational checks and offline reports exist. Several source-specific tests and native runs are already recorded. | Start with live socket ownership (EX-09). Then close the remaining source, timeline, file and check scenarios below. Apply the severity rubric as each check is reviewed. |
| Windows collection | Standalone PowerShell checks exist. The draft Rust runtime handles saved cases. | After the portable runtime lands, enable shared import readers first, then native discovery, timed capture and check dispatch. |
| Disk and RAM | The roadmap selects the backends. The acquisition and analysis commands are planned. | Land safe acquisition preflight with its first real backend. Deliver disk capture, disk recovery, RAM capture and offline memory analysis as independently tested changes. |
| Distribution | The release workflow publishes a Linux x86_64 archive and checksum. | Exercise the complete workflow on the target VMs, then deliver the Windows x64 ZIP and both verified bootstraps. |

## Decisions shared by all slices

1. **Keep one case format and report generator.** Rust owns config, child processes, case
   writes, verification and rendering. Native code or existing scripts handle platform
   discovery. Share parsers wherever the input format is shared. This lets a Windows reviewer
   inspect Linux evidence offline without running Linux commands. Old flat CLI flags, check
   names, saved configs, optional fields and standalone wrappers keep their meanings.
2. **Write evidence before interpretation.** Record raw bytes, capture time, original source
   identity and case-relative path. Normalize a fact with a pointer back to the raw artifact and
   its line, record ID or offset where available. Keep byte counts tied to their source meaning.
   A logged command, an acknowledged transfer and a recoverable copy answer different questions.
3. **Keep three independent judgments.** Coverage records whether a source was collected, empty,
   unavailable, denied, unsupported, failed, skipped or cancelled. Evidence level records what
   supports an observation. Severity records the urgency of a finding. A failed reader adds a
   coverage gap even if other readers return zero findings. Use the
   [severity rubric](../report-standard.md#assigning-severity) for findings.
4. **Use an explicit operation boundary.** Review and analysis use existing inputs read-only.
   Acquisition requires an explicit source, destination and execution choice. A dry-run
   validates selection and reports unknown prerequisites before side effects. Forensic tools and
   matching symbols are supplied locally. Record the tool actually used. This keeps collection
   reproducible and lets an operator see why a backend could not run.
5. **Extend the existing implementation in vertical slices.** For each source, connect discovery
   or import to the case writer, parser, report and a fixture through the normal CLI. Run the
   corresponding native scenario before marking the ledger row complete. Keep synthetic fixtures
   in Git and private VM evidence outside Git.

## Saved-case review and portable runtime

Finish [PR #76](https://github.com/iamb4uc/opsforge/pull/76) against its final diff. Check
Windows output-directory creation and the regressions for linked ancestors and descendants
surviving a finished process leader. Keep platform permissions and child-tree ownership in the
platform/runtime layer. The same verifier, rebuilder and review UI should work without elevation
on both systems.

| Trial | Expected result |
|---|---|
| Open a Linux-created synthetic case in a Windows terminal as an ordinary user. Verify, rebuild in bundle mode, move the bundle and open its pages offline. | Recorded integrity matches, links work after relocation, and copied output inherits the private destination ACL. Compare source file inventory and hashes before and after review. |
| Rebuild in linked mode, then try a cross-volume destination, a junction or symlink ancestor, an existing output and an overlapping source/output. | Same-volume relative links resolve while the source exists. Unsupported or unsafe destinations produce a useful refusal before writing into the source. Offer bundle mode for cross-volume output. |
| Remove a generated report, alter a raw artifact, remove final checksums and supply malformed normalized data in separate fixtures. | A missing generated report can be rebuilt. A known source mismatch or malformed required data blocks rebuilding. Missing final checksums require an explicit override and a visible unverified label. Verify returns 0 for a match, 1 for discrepancies or unverified data, and 2 when evaluation cannot run. |
| Cancel an owned process tree and finish a leader with a child still running. | Owned descendants exit, an unrelated job survives and partial case output remains readable. Record the lifecycle paths actually exercised. |

Run native Windows Rust and PowerShell CI, exercise the Windows TUI and inspect all nine
existing pages in both review modes. Repeat the exchange in the other direction once Windows
collection can produce a native case. [Verifier](../../investigate/src/verify.rs) ·
[Rebuilder](../../investigate/src/rebuild.rs) ·
[Saved-case fixtures](../../investigate/tests/verify_case.rs)

## Linux evidence and acceptance cases

**First change — EX-09.** The collector currently normalizes one `ss` snapshot and separately
renders packet summaries. During the selected capture, bracket socket samples with recorded
times. Use a common UTC time basis for packet and socket records, retain the raw samples, and
record protocol, local/peer endpoints, network namespace when known, PID and process start
identity where available. Only associate a packet with a **candidate** owner when samples
surrounding it agree on a unique socket and process within the recorded sampling interval.
Require stable socket identity and PID plus process start identity (or an equivalent stable
process identifier). An endpoint and numeric PID alone leave ownership unresolved. Record the
interval and both evidence references. Even agreeing samples leave a gap between observations.
This design can miss short-lived connections and keeps the original packet useful when it does.

Keep the packet's existing evidence link. Extend its normalized event with an optional ownership
record containing the candidate identity, sample times and references to the socket
observations, or the reason ownership is unresolved. Old cases can omit this field. On the
Network page, the operator should be able to open the packet and the observations that support
the candidate independently.

In an isolated guest, generate a known TCP connection in each direction, then exercise
concurrent or reused endpoints, a short-lived connection, UDP with no peer, an inaccessible
owner and cancellation. A unique match shows the expected candidate and evidence links.
Ambiguity, a missing bracket, an unknown namespace where scopes can overlap, or a wall-clock
discontinuity leaves the packet unattributed with a reason. The saved capture and completed
samples remain available on cancellation. [Collector](../../investigate/src/collect.rs)

For the remaining rows, reuse existing readers and tests. Each reader needs a positive record, a
valid empty input, and its relevant failure or ambiguity case. Assert the normalized facts,
coverage and raw link in the generated report.

| Ledger | Implementation path | Observable pass condition |
|---|---|---|
| EX-01 | Extend browser SQLite snapshot tests to multiple users and native, Flatpak and Snap locations. Exercise open databases and WAL files. | Known visits/downloads retain the correct profile and source. An open, locked database yields known records when a consistent snapshot is readable. Repeated changes beyond the retry limit or a denied profile produce a specific coverage reason. |
| EX-02 | Feed HAR, FTP xferlog and HTTP access records through the transfer reader from both endpoint perspectives. | Direction, outcome and byte basis match the fixture. A request with an unknown outcome retains that uncertainty. |
| EX-03 | Pair rclone operations with their recorded invocation context. Test copy/sync/move, single-file forms, flags and interleaved runs. | Known context yields the expected source/destination. Overlapping runs leave ambiguous operations unassigned. |
| EX-04 | Exercise rsync, OpenSSH/SFTP and FileZilla transaction readers with concurrent sessions, failures and metadata-only updates. | The record identifies the correct session, local/server perspective and byte meaning. A login alone creates no completed transfer. |
| EX-05 | Exercise AWS, Azure and Google Cloud CLI readers with command-only, acknowledged, skipped and failed operations. | Reports identify the strongest recorded outcome and link to the supporting command, request or manifest row. |
| EX-06 | Replay native Nextcloud and Syncthing records for local changes, remote changes, failed sync and missing logging. | Local filesystem work and observed transfer activity remain distinguishable. Absent logging is visible. |
| EX-07 | Reuse application discovery and export readers for indexed mail, chat exports and opaque stores. | A known attachment reference links to the exact metadata. Encrypted, missing or unsupported content is labelled explicitly. |
| EX-08 | Extend retained DNS, VPN, proxy, firewall and local Docker fixtures to malformed or unsupported formats and disabled logging. | Queries, VPN snapshots, proxy responses, logged packets and container streams retain their original meaning and source identity. |
| TL-01 | Normalize journal, auth, audit, session, shell and package records. Preserve original time, offset and source. | An explicit-offset event sorts at its known UTC instant. A record with unknown time displays its original value and uncertainty. |
| TL-02 | Include rotated and compressed logs, ambiguous years, truncated streams and filesystem metadata. | Preserve original bytes and report partial decoding. Keep modification and metadata-change times distinct. |
| DL-01 | Resolve referenced files only within the selected local scope. Stream permitted regular files into private output and hash the saved bytes. | The report links the reference, timeline event, size, type and digest. A changed, missing or unsafe path retains the reference and coverage reason. |
| OP-01 | Run the 15 integrated Bash checks through the existing staged runner and standalone contract. | Controlled success, empty, denied and failed runs preserve check IDs, raw output, findings and status. An unavailable firewall backend is visible. |
| OP-02 | Use the current target and baseline validation. Preserve selected inputs and create baselines only on explicit selection. | Missing targets fail preflight. Compare reports a known change. Creating a new baseline leaves the previous baseline intact. |
| UI-01 / UI-02 | Exercise setup, saved config, unattended CLI, cancellation, review and report links. Add acquisition and analysis choices with their implementing slices. | The same selections reach the same workflow. A real terminal and desktop/mobile offline browser can reach status, gaps and original evidence on every generated page. |
| RT-01 / RT-02 | Keep private output, trusted staged scripts, owned children and incremental case records. Exercise unsafe paths, denied writes, interruption and a full guest disk. | Unsafe paths are rejected. Saved bytes survive interrupted work and the next review reports the incomplete state. |

AQ-01 through AQ-05 and MA-01 are covered under disk and memory below.
[Browser snapshots](../../investigate/src/browser.rs) ·
[Transfer readers](../../investigate/src/transfers.rs) ·
[Application discovery](../../investigate/src/applications.rs) ·
[Check inputs](../investigator-checks.md)

**Finding noise and report usability.** Keep stable IDs and the existing findings schema. For
each tuned check, compare a known benign case, an allowlisted case, a near-match and an
actionable finding. Retain the raw evidence and coverage in all four. The intended match
suppresses or downgrades only the documented condition. The actionable case still names the
affected object, evidence and next check. Repeat the review with a reader opening the offline
report on desktop and mobile. They should be able to locate the source, explain the assigned
severity and identify the next action without consulting the collector operator.

## Windows collection and check parity

Reuse the private directory ACLs and owned child jobs from #76. Add native elevation detection
to Windows collection so privilege-dependent sources can report denial and others can continue.
Separate Linux discovery from portable parsers before enabling them in the Windows build. Share
SQLite snapshot logic where supported. Extend the typed check configuration with Windows check
names, keep legacy Linux configs readable, and validate selections for the chosen collector.
Feed standalone PowerShell results into the existing case Checks page. Retain PowerShell 5.1
compatibility and exercise PowerShell 7. [Configuration](../../investigate/src/config.rs) ·
[Windows scripts](../../scripts/windows) · [PowerShell test entry point](../../bin/test.ps1)

| Source | Implementation | Pass condition in a disposable Windows guest |
|---|---|---|
| Browsers, applications and transfers | Discover Chromium, Edge, Firefox and apps on selected fixed volumes. Reuse all supported import readers. Skip junctions and network shares. | Profile and WAL ownership match. Both OSes yield equivalent facts from the same imports. A consistent open snapshot succeeds. Denied or unstable stores give a bounded coverage reason. |
| Events and PowerShell | Preserve selected EVTX originals or native exports. Normalize structured event fields including provider, channel, record ID and time. Capture PowerShell activity where logging exists. | A seeded event is reachable by its native record identity. Disabled logging, missing channels and denied access each show the applicable reason. |
| Inventory and network history | Record installed software, fixed volumes, TCP/UDP endpoints and owner observations. Read available DNS, VPN, proxy and firewall sources and explicitly selected local Docker data. | Known programs, volumes and connections match the guest inventory. A UDP endpoint without a recorded peer keeps that field unknown. Remote Docker contexts and network drives stay outside automatic discovery. |
| Pktmon | Check session state, start only an explicitly selected timed capture and record ownership. Retain ETL, derived PCAPNG and summaries with hashes and capture times. | A controlled packet appears in the summary. An existing unrelated capture continues untouched. Failed conversion preserves ETL and marks the derivative unavailable or failed. Cancellation cleans up only the owned session. |

Reuse the existing triage, persistence, scheduled-task, event timeline, log-tampering, firewall,
network-exposure, Defender, privilege and service checks. For each new check below, run it
standalone and through the investigator. Assert a normal case, the named signal and a denied or
unavailable input. The report must preserve the command result and raw evidence in each case.

| New check | Native evidence and expected signal |
|---|---|
| Disk pressure | Compare free capacity with the configured threshold on a test volume. Report the affected volume and measured value. |
| TLS inventory | Probe only listed test endpoints. A deliberately expiring certificate yields the expected identity and expiry. |
| Process tree | Resolve parent/child IDs with start times. An exited or reused parent leaves parentage uncertain. |
| Privileged-object drift | Compare selected owners, SIDs and ACLs against the baseline. Show the changed object and permission. |
| Windows OpenSSH | Inspect service state and applicable configuration. A known change is visible and a missing installation has explicit coverage. |
| Configuration and registry drift | Compare selected files, keys, types and values. Show controlled additions, changes and removals. |
| Network path | Use the configured destination and optional baseline. Report the changed route or the stage at which observation failed. |
| Log-source silence | Compare the latest event age with the configured threshold. Distinguish a stale source from one the collector cannot read. |
| Web triage | Parse retained IIS, Apache and nginx fixtures and link a seeded request to the original file and record. |
| Missing process image | Recheck process identity and image-path access. Distinguish an absent file, an exited process and access denial. |

## Disk acquisition and recovery

Expose the planned commands through both the CLI dispatcher and TUI. Reuse the case writer,
owned child runner and cancellation path. The approved command spellings are in the
[roadmap](../investigator-roadmap.md#shared-workflow-and-compatibility).

| Proposed entry point | Inputs specific to this operation | Result |
|---|---|---|
| `acquire disk --config FILE --execute` | Selected device, identity and range, output on separate storage, backend, optional live or resume selection | A case containing the image, progress or segment records, verification results and acquisition status |
| `analyze disk --config FILE` | Source case or identified image, selected recovery method, new output directory | A derivative case with recovered files and provenance back to the input |
| `acquire memory --config FILE --execute` | Selected host/backend, supplied tool or module, private destination with sufficient space | A new acquisition attempt with an identified image or an explicit partial/blocked result |
| `analyze memory --config FILE` | Identified memory image, local symbols, selected plugins and new output directory | A derivative case with per-plugin observations, coverage and source references |

Each entry point follows `opsforge-investigate`. Dispatch these verbs before legacy collection
argument handling. Validate operation-specific configuration in Rust so a disk selection cannot
fall through to default collection. Acquisition without execution selection displays preflight
only. Bind the TUI confirmation to the source, range and destination the operator reviewed. Use
a trusted executable path and argument array for each backend. Keep case paths and
source-controlled strings out of shell evaluation.

1. **Preflight (AQ-01 / AQ-02).** Read the configured device identity, size, selected range,
   destination, backend and requested mode. Resolve underlying physical storage, including
   partitions and mounted paths. Refuse overwrite, overlapping or unresolved storage, and silent
   fallback to another source. Live capture requires explicit acknowledgement and carries a
   changing-source label. Dry-run reports resolved values, missing dependencies and any identity
   check that needs privilege. Recheck identity and separation immediately before acquisition.
2. **Capture.** On Linux, run ddrescue with a case-owned raw image and mapfile. On Windows, use
   native ewfacquire and ewfverify on ordered E01 segments. Record backend path, version,
   digest, arguments, exit status, range, recovered byte count, bad or unattempted ranges and
   artifact digests. Verify the requested range against the backend record. Record image or
   segment integrity separately from source completeness.
3. **Interrupt or resume.** On cancellation, ENOSPC, a read error or a missing segment, retain
   and describe every partial artifact. Resume only after explicit selection, matching
   source/range and verification of the previous image and progress records, using a backend
   with validated resume semantics. Otherwise preserve the attempt and require a new
   destination.
4. **Analyze and recover (AQ-03).** Read the verified source image without modification. Use
   Sleuth Kit for ext4, FAT32, exFAT and NTFS metadata recovery. Use PhotoRec for carving,
   including XFS/Btrfs limits. Use ewfexport to create the raw E01 derivative for carving and
   record its parent segments and digest. Write recovered bytes under generated safe names in
   separate output. Record hashes, offsets or filesystem identifiers, and original path/time
   only when the source supplies them.

**Acceptance.** For each of ext4, FAT32, exFAT and NTFS, prepare a disposable disk with known
files and retain the expected digests separately. Delete a fixture file with recoverable content
and record the digest of the resulting media stream before acquisition. The raw capture or
reconstructed E01 media stream matches the expected bytes for the selected range. A recoverable
file matches its known digest. A carved-only file shows its available location and unknown
original path. Test same-device partitions, an existing destination, wrong resume identity,
interruption, a missing E01 segment and overwritten/TRIMmed content. On a supported resume path,
interrupt a static fixture capture and verify that resuming produces the same media digest as an
uninterrupted run. Report identified unreadable or unattempted ranges and preserve uncertainty
about historical content whose existence or loss cannot be established. Exercise actual native
Windows physical-device access in the isolated guest before claiming that backend.

## RAM acquisition and offline analysis

| Ledger | Implementation path | Acceptance case and expected result |
|---|---|---|
| AQ-04 | On supported Linux hosts invoke the selected, locally supplied AVML binary with a new private destination. Record host kernel, tool identity, format, size, timing, status and image digest. | An allowed guest produces a readable image of the declared format. A blocked kernel, cancellation or full destination produces a specific failure or partial result. |
| AQ-05 | Support explicitly selected LiME modules built for the target kernel. Check kernel compatibility and the configured trust policy before load. Record whether this run loaded the module. | Test a matching module, wrong kernel, blocked signature and an already loaded module. Clean up only resources this run created and record the result. |
| Windows RAM | Use the supplied WinPmem package and its trusted signed driver. Respect Secure Boot, HVCI and driver policy. Track session/driver ownership and preserve partial output. | A supported guest produces an identified, hashed image. A policy refusal is reported. An unrelated pre-existing driver/session survives cancellation. |
| MA-01 | Run external Volatility 3 offline against an identified image and locally supplied matching symbols. Preserve each selected plugin’s version/context, output, exit state and provenance. Cover processes, ancestry, modules, network, available history and suspicious-region leads. | A known sample yields its seeded observations and links to raw plugin output. Wrong symbols, missing plugins, unsupported formats and genuine empty results have distinct outcomes. |

A fresh RAM capture is a new observation. Never append a subsequent capture to a partial
snapshot. Validate selected tools offline and record their actual identities using the
[backend pins](../linux-capabilities.md#dependency-pins). Use disposable guest RAM or approved
offline samples throughout.

### Forensic case and report contract

Use case-relative artifact references for the image, segments, map, tool output, recovered
content and any derivatives. Stream large inputs and hashes. Store per-operation normalized
records with the selected source and range, backend identity, start/end times, outcome, parent
artifact digests and coverage details. Register new required records with both verification and
rebuilding for cases that declare the new format. Older case versions can omit them.

Render **Acquisition**, **Recovered Files** and **Memory** from normalized data. An interrupted
capture shows saved bytes and outstanding ranges. A recovered file links to its origin and
digest. A failed plugin shows the reason beside its coverage. Verify all retained raw artifacts,
including partial ones. Rebuilding into a new destination must preserve original bytes and
hashes, support independent bundles and resolve linked-mode evidence under the existing rules.
Test a missing segment, malformed records and a legacy case with none of these pages’ inputs.
[Case writer](../../investigate/src/case.rs) ·
[Report generator](../../investigate/src/report.rs)

## Cross-platform release decision

For each implementation PR, run `cargo fmt --manifest-path investigate/Cargo.toml --check`,
`cargo clippy --locked --all-targets --manifest-path investigate/Cargo.toml -- -D warnings` and
`cargo test --locked --manifest-path investigate/Cargo.toml`. Run the changed collector against
a fixture through the packaged CLI. Record the input identity, expected fact or coverage state,
actual report record and evidence link. Run native collection, privileged and acquisition trials
only in isolated guests with synthetic workloads.

| Gate | Required evidence for the release candidate |
|---|---|
| CI and compatibility | On Linux and Windows run formatting, clippy, build and Rust tests. Run shell checks, Docker feasibility, PowerShell 5.1/7 and Pester. Compare old config/flat CLI behavior, both review modes, corrupt inputs, permissions and partial-case handling. |
| Native VMs | Ubuntu 24.04/26.04, Debian 13, AlmaLinux 9/10, pinned Arch and Void glibc/musl snapshots, Alpine 3.24, x64 Windows 10 22H2, Windows 11 and Server 2022/2025. Record OS image/build, kernel, tools, candidate commit and each scenario outcome. A missing required target leaves the full compatibility claim pending. |
| Operator workflow | Run collect, verify and rebuild across OSes. Exercise acquisition/analysis on known-content guest media and blocked/partial scenarios. Use real terminals and offline desktop/mobile browsers for every generated page. Verify raw links, original hashes, readable errors, keyboard operation and cleanup. |
| Packages and bootstrap | Extend the existing workflow to build the native Windows x64 ZIP beside the Linux x86_64 tarball. Publish a SHA-256 checksum for each. Exercise tag-pinned Linux and PowerShell bootstraps on fresh guests. A mismatched digest must stop execution. On success, launch the packaged binary, produce a case, verify it and confirm cleanup. |
| Publish | Record private evidence locations and safe summaries against the tested revision and package hashes. Release from a signed tag after required gates pass. Download the published assets, compare them with the validated packages and repeat the bootstrap smoke run before marking delivery complete. |

Each gate records the expected result, observed result and remaining limitation. Promote only
the capability and platform combination the evidence covers.
[Testing entry points](../testing.md) · [Release workflow](../../.github/workflows/release.yml)

## Deferred decisions

These items stay outside the current release. The reopening criteria below give a future
proposal a bounded first implementation and a result to demonstrate.

| Item | First implementation and result if reopened |
|---|---|
| Raw-parser replay | Run a selected versioned parser against preserved raw inputs in a new derivative case. Reproduce known records and explain differences while the original case still verifies. |
| Cross-case comparison | Compare two explicitly selected verified cases using stable identifiers and recorded time coverage. A seeded change is visible, and missing coverage remains unknown. |
| Annotations | Store analyst notes in a separate record bound to a case digest and evidence reference. Export and reopen the note while the original evidence hashes still match. |
| Fleet management | Begin with an opt-in inventory of case summaries and authorized access to individual cases. Demonstrate host isolation, permission checks and an audit trail before proposing remote operations. |
| Automatic remediation | Requires a separate change of scope and an action-specific design. First demonstrate a preview and an explicitly approved, reversible action on a disposable fixture, with before/after evidence. |
| AI verdicts | Requires a separate evaluation decision. Begin with offline, human-reviewed suggestions on labelled synthetic cases, cite each evidence item and measure errors and abstentions. Human findings and original evidence remain authoritative. |
