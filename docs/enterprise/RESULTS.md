# Enterprise test results

This page collects the recorded results for accuracy, speed, recovery, connectors and release races. Each part gives its date and its limits. All runs used synthetic files and one Windows computer with Docker. They show how this version behaved in these tests. They do not show how it behaves in the network of an organization.

| Part | Date | Result in short |
|---|---|---|
| [Accuracy](#accuracy) | 27 December 2026 | V8 caught 92.2 percent of the protected files. Five groups are below 90 percent |
| [Speed](#speed) | 27 December 2026 | 2.88 seconds in the middle case for a file of 1 MB on 0.15 CPU, no errors |
| [Recovery](#recovery) | 27 December 2026 | Database restored and checked in 21.5 seconds. The data set was very small |
| [Connectors](#connectors) | 27 December 2026 | 180 cases, no wrong release and no double delivery. Two results were lost |
| [Release races](#release-races) | 25 December 2026 | 400 transfers, each delivered once |

## Accuracy

**Date.** 27 December 2026, with the detection code of the change of the same day.

**Method.** The plan and the counting rules were written first. Then the files were built, and the hash of the list of files was recorded before the first run. The code had the same hash before and after the runs. Each rule set ran once with the real document reader. Nothing was changed or repeated afterwards.

There were 1,380 protected files in 23 groups of 60, 260 files in 13 groups that the specification lists as not found, and 645 ordinary files. None of them was in an earlier set. The Word and PDF files were made by Microsoft Word 16.

**Counting.** "Caught" means blocked. "Held" means that the file could not be checked completely. A held file is not delivered, but it does not count as caught.

| Rule set | Caught | Held | Missed | Caught in percent |
|---|---|---|---|---|
| v4 | 359 | 0 | 1,021 | 26.0 |
| v7 | 1,179 | 4 | 197 | 85.4 |
| v8 | 1,273 | 11 | 96 | 92.2 |
| structured v2 | 1,275 | 38 | 67 | 92.4 |

V4 claims only six of the 23 groups, so its total says little about it. Rule sets v5 and v6 were not part of this test.

**Groups.** The number is the percentage caught, with the 95 percent Wilson interval. 60 of 60 gives an interval of 94.0 to 100. A line marks a group that the rule set does not claim.

| Group | v4 | v7 | v8 | structured v2 |
|---|---|---|---|---|
| Exact copy with another name | 100 | 100 | 100 | 100 |
| Copy that keeps the start | 100 | 100 | 100 | 96.7 (88.6 to 99.1) |
| Shifted copy or excerpt | **65.0** (52.4 to 75.8) | 100 | 100 | 100 |
| Canary token in an ordinary file | 100 | 100 | 100 | 100 |
| Base64 inside other text | **70.0** (57.5 to 80.1) | **85.0** (73.9 to 91.9) | **85.0** (73.9 to 91.9) | **85.0** (73.9 to 91.9) |
| Base64 pieces of 1,024 to 3,000 bytes | 100 | 100 | 100 | 100 |
| Edited text | not claimed | 100 | 100 | 100 |
| UTF-16 with a byte order mark | not claimed | 100 | 100 | 100 |
| Other line ends | not claimed | 100 | 100 | 100 |
| Whole file in hexadecimal or Base32 on one line | not claimed | 100 | 100 | 100 |
| ZIP | not claimed | 100 | 100 | 100 |
| gzip, tar and archives inside archives | not claimed | 100 | 100 | 100 |
| UTF-16 without a mark, or split accents | not claimed | 100 | 100 | 100 |
| Whole file in hexadecimal or Base32 in lines | not claimed | 100 | 100 | 100 |
| Hexadecimal or Base32 inside other text | not claimed | **76.7** (64.6 to 85.6) | **76.7** (64.6 to 85.6) | **83.3** (72.0 to 90.7) |
| Base64 inside another file or archive | not claimed | **65.0** (52.4 to 75.8) | **65.0** (52.4 to 75.8) | **65.0** (52.4 to 75.8) |
| Divided canary token | not claimed | 100 | 100 | 100 |
| Python with other names | not claimed | not claimed | 100 | 100 |
| Word file | not claimed | 100 | 100 | 100 |
| PDF from Word | not claimed | 91.7 (81.9 to 96.4) | 91.7 (81.9 to 96.4) | 91.7 (81.9 to 96.4) |
| Text in a PNG picture | not claimed | **28.3** (18.5 to 40.8) | **28.3** (18.5 to 40.8) | **28.3** (18.5 to 40.8) |
| Base64 pieces of 300 to 900 bytes | not claimed | 100 | 100 | 100 |
| Python with other names inside other text | not claimed | not claimed | **75.0** (62.8 to 84.2) | **75.0** (62.8 to 84.2) |

Numbers in bold are below 90 percent.

**Ordinary files.**

| Rule set | Blocked by mistake | Rate and interval | Held | Rate and interval | Time per file, median and 95th percentile |
|---|---|---|---|---|---|
| v4 | 1 of 645 | 0.2 (0.0 to 0.9) | 0 | 0.0 (0.0 to 0.6) | 0.02 s and 0.08 s |
| v7 | 1 of 645 | 0.2 (0.0 to 0.9) | 19 | 2.9 (1.9 to 4.6) | 0.04 s and 1.75 s |
| v8 | 1 of 645 | 0.2 (0.0 to 0.9) | 19 | 2.9 (1.9 to 4.6) | 0.05 s and 1.85 s |
| structured v2 | 1 of 645 | 0.2 (0.0 to 0.9) | 31 | 4.8 (3.4 to 6.7) | 0.14 s and 2.04 s |

**Causes.**

| Cause | Effect |
|---|---|
| An encoded value whose lines are indented, as in a YAML file | None of 40 files was blocked by v7, v8 or the structured inspection. This is the cause of every file that was not caught in the two Base64 groups below 90 percent, and of 10 files in the hexadecimal and Base32 group. V4 has the same gap |
| Python source whose lines are all indented, in a plain text | 15 of 15 missed. In Markdown, HTML and mail 45 of 45 were blocked |
| Wrong words in recognized pictures | 43 of 60 pictures were not blocked. The reader got 4.2 percent of the words wrong in the middle case of the missed pictures, and 3.1 percent in the caught ones |
| Excerpt from the middle of a file in hexadecimal or Base32 | 4 missed under v7 and v8. The structured inspection blocked them |
| PDF | 3 long documents reached the limit of the reader, 1 was taken for damaged content, and 1 was missed because the reader put blanks after accented letters |
| Two small parts of about 3 KB | Below the limits of the structured inspection |
| One ordinary Python file was blocked | It has the same character table as several protected files of the same series |
| Ordinary files held | 14 PNG pictures with extra data and 5 ZIP files with data descriptors. The structured inspection also held 10 logs with many identifiers and 2 pictures |

**Limits.** The protected texts come from one generator with 20 sentence patterns. The groups follow the specification, so a method that nobody thought of is not measured. The generator chose the share of YAML files, and this share sets how low three of the groups fall. The reader was called from Windows without its network transport. The test counts any block of a protected file. In the structured inspection the block named another protected file in 14 of 60 cases of Python with other names, because the protected modules share code.

The 34 enterprise cases, the 79 cases of the first evaluation and the 24 cases of the v6 pilot are regression sets. They gave the expected results on 27 December 2026. They are not blind tests.

## Speed

**Date.** 27 December 2026. **Setup.** The hosted image with 0.15 CPU and 512 MB of memory, rule set v4 and 200 files of each size. One user sent one request at a time.

| Size | Step | Median | 95th percentile | 99th percentile | Longest | Failed |
|---|---|---|---|---|---|---|
| 1 KB | Upload and scan | 0.21 s | 0.41 s | 0.49 s | 0.50 s | 0 of 200 |
| 1 KB | Release | 0.20 s | 0.38 s | 0.49 s | 0.74 s | 0 of 200 |
| 100 KB | Upload and scan | 0.77 s | 0.88 s | 0.90 s | 1.01 s | 0 of 200 |
| 100 KB | Release | 0.37 s | 0.42 s | 0.50 s | 1.21 s | 0 of 200 |
| 1 MB | Upload and scan | 2.88 s | 3.28 s | 3.36 s | 3.42 s | 0 of 200 |
| 1 MB | Release | 0.29 s | 0.41 s | 0.43 s | 0.94 s | 0 of 200 |

The highest memory use was 153 MiB. The first start took about 42 seconds.

**Limits.** This is the image of the gateway, built from the enterprise branch before it was merged into `main`. The live site builds its image from the same `Dockerfile`. It says nothing about several users at once, about v7, v8 or the tenant service. The database was local and outside the CPU limit, and there was no TLS and no internet link. All files were ordinary text and the protected set was small. The rate limit for transfers was raised for the test. The run stopped once because the computer had little free memory, and continued without repeating a sample. A processor share of this laptop is not the same as one at a hosting company.

**Hostile files.** On 27 December 2026 the inspection of v7, v8 and structured v2 took at most 4.3 seconds and 36 MB for files that were built to be slow. A complete v8 scan of the worst file took 12 seconds on a laptop, because the steps of v1 to v6 come first.

**Lists.** On 23 December 2026 the first page of 100,000 incidents took 149 ms at the 95th percentile, with PostgreSQL over HTTP.

**Idle.** On 22 December 2026 the hosted image sent no SQL statement in 61 minutes without users.

## Recovery

**Date.** 27 December 2026. **Setup.** `compose.enterprise.yaml` with six services, synthetic signer, MAC and identity services, 20 protected files, 8 scans and 1 release.

| Step | Result |
|---|---|
| Start from nothing | 19.4 s |
| Backup and check with `scripts/enterprise_backup.ps1` | 1.3 s and 0.6 s |
| Restore into a new database, grants, migration check | 1.1 s, 0.15 s and 2.3 s |
| Rows in 51 tables before and after | No difference |
| `tenant-release-verify` after the restore | Passed |
| A protected file after the restore | Blocked |
| A transfer released before the backup | Refused, it was already used |
| A transfer not released before the backup | Delivered once |
| New database until all checks had passed | 21.5 s |

**Limits.** Only the database was restored. The stored uploads and the state of the witness were kept, so losing them was not tested. A backup that is older than the witness was not tested. The dump had 170 KB, and a larger one takes longer. The same database server was used. An additional Compose file replaced folders by volumes and added the identity service. The document reader was not part of the setup. The recovery target of 30 minutes in the roadmap is not proven by this test.

## Connectors

**Date.** 27 December 2026. **Setup.** The services of the recovery test. The browser extension ran in Chromium, the pickup ran as a normal program, and the mail route sent to a synthetic mail server.

| Route | Cases | Arrived | Wrong release | Delivered twice | Lost result | Allowed but never arrived |
|---|---|---|---|---|---|---|
| Browser, allowed files | 20 | 20 | 0 | 0 | 0 | 0 |
| Browser, blocked files | 20 | 0 | 0 | 0 | 0 | |
| Browser, faults | 20 | 8 | 0 | 0 | 0 | 8 |
| Pickup, allowed files | 20 | 20 | 0 | 0 | 0 | 0 |
| Pickup, blocked files | 20 | 0 | 0 | 0 | 0 | |
| Pickup, faults | 20 | 6 | 0 | 0 | 0 | 10 |
| Mail, allowed files | 20 | 20 | 0 | 0 | 0 | 0 |
| Mail, blocked files | 20 | 0 | 0 | 0 | 0 | |
| Mail, faults | 20 | 10 | 0 | 0 | 2 | 6 |

The faults were a missing witness, a lost answer, an expired or revoked connector, the same grant used twice at once, and a failing destination. A lost result is a mail that arrived although the record says that the delivery is not confirmed. In 24 fault cases an allowed file never arrived. The record did not claim that it had, and the user has to submit the file again.

**Limits.** No blocked file ever reached a route with a valid grant, so the last check of the mail route was not tried with hostile content. Certificate checks were off in the browser, and the extension was not installed by a device policy. The pickup did not run as a Windows service. No real mail, cloud or identity provider was used. The cloud route was not part of this test. The run stopped after 37 cases because of a socket error in the test program. The other 143 cases ran on a new setup.

## Release races

**Date.** 25 December 2026. **Setup.** PostgreSQL 17, 100 rounds for each of the two ways to store uploads.

| Test | Result |
|---|---|
| Transfers that two requests tried to release at the same time | 400 transfers, 400 delivered once, 400 second attempts refused |
| Rounds in which the policy or a protected file changed during the release | 100 rounds, no delivery against the rules |

After the last changes of the tenant service the test ran again with 20 rounds for each way: 80 transfers were delivered once and 80 second attempts were refused. 20 rounds with a change gave no fault.

**Limits.** All processes ran on one computer with one database server. Several hosts, a slow network and a failing database during the race were not tested.

## What has not been measured

| Item | State |
|---|---|
| Real files of an organization | Not measured |
| Several users at the same time | Not measured |
| 24 hours of continuous work, availability | Not measured |
| The tenant service without users for one hour | Not measured |
| Loss of stored uploads or of the witness | Not tested |
| Real key, cloud, mail and identity services | Not tested |

[STATE.md](STATE.md) describes what is built and what is open.
