<!--
title: Attacker lifecycle coverage
audience: operator
status: draft
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-12-02
-->

# Attacker lifecycle coverage

This page maps the stages of an intrusion to the evidence Propolis 1.0.0 produces for each
one, and says plainly where there is none. It is a draft written against the source for the
scope-expansion brief's section 14 exercise. No code changed to produce it.

Three evidence classes are used:

- **Observed**: a sensor records the behavior itself, as an event.
- **Inferred**: the behavior is derived from events by tagging, signals or the campaign indexer.
- **Invisible**: nothing records it, because a honeypot never sees that part of an intrusion.

ATT&CK tactic names below are the common placement of each technique and are marked
`[unverified]`: they were not re-confirmed against the matrix during this exercise, because
the matrix site was not reachable from the build environment. The technique ids themselves
come from `crates/review/src/attack/rules.rs#RULES`.

## What the tagger covers today

The rule table has 28 rules over 20 technique ids: T1005, T1033, T1037.004, T1053.003,
T1057, T1059, T1059.004, T1070.004, T1082, T1083, T1098, T1098.004, T1105, T1110, T1136,
T1222.002, T1496.001, T1543.002, T1685 and T1686. It reads commands from the
shell-and-database sensors, downloads and uploads, and the `ssh_brute_force` signal.

## Stage by stage

| Stage | Observed | Inferred | Invisible | Status |
| --- | --- | --- | --- | --- |
| Reconnaissance | Connection attempts on every sensor, including the catchall | Sweep and scanner grouping in campaigns | Anything done before the first packet | Covered |
| Initial access | Credential attempts, authenticated sessions, HTTP requests matching attack signatures | `ssh_brute_force` to T1110; confirmed-real scoring on authenticated TCP honeypot sessions | Exploits against software Propolis does not emulate | Partial: HTTP attacks have no ATT&CK rule |
| Execution | Shell, SQL and Redis commands | T1059, T1059.004 | Anything the fake shell cannot run | Covered for shell and databases |
| Persistence | Commands that add keys, users, cron entries and units | T1098, T1098.004, T1136, T1053.003, T1543.002, T1037.004 | Persistence that needs a real host | Covered |
| Privilege escalation | Attempted commands only | None | Whether an escalation would have worked | Weak |
| Defense evasion | File deletion and permission-change commands | T1070.004, T1222.002 | Log tampering on a real host | Partial |
| Credential access | Passwords tried, never stored | Brute-force signal | Credential reuse across hosts | Limited by design |
| Discovery | Enumeration commands | T1033, T1057, T1082, T1083 | Network discovery beyond the honeypot | Covered for host discovery |
| Lateral movement | Nothing | Nothing | All of it: there is no second host to move to | Invisible |
| Collection | SQL reads and file reads | T1005 | Collection staged off-box | Partial |
| Command and control | Download of a second stage | T1105 | The channel after the download | Partial |
| Exfiltration | Uploads on every sensor except adb | Upload tagging | Upload forms posted over HTTP | Partial |
| Impact | Mining indicators, destructive commands | T1496.001 | Real resource use | Partial |

## Findings

1. **HTTP attack tags reach no consumer beyond the origin policy.** `metadata.http_attack` is
   written by `sensor-http` and read by the origin table in
   `crates/sensor-wire/src/origin.rs#SENSORS`. The ATT&CK rules do not read it, so a web
   exploit never gets a technique id. T1190 (exploit public-facing application) is the likely
   candidate `[unverified]`. This is the one gap tied to the HTTP work added in 1.0.0.
2. **No lateral-movement evidence exists.** That is a property of a single-host honeypot, not
   a defect, but the lifecycle view should say so rather than imply coverage.
3. **Credential reuse cannot be correlated.** Passwords are never stored, which is a
   deliberate invariant. Correlating reuse would need synthetic canary credentials issued by
   the sensors, and that is a design decision for the operator.
4. **Credential discovery in the fake filesystem** (reading planted key or config files) is
   `[unverified]`: it was not traced through the file-read tagging.
5. **Exfiltration over HTTP** is untagged because upload forms are not classified as uploads
   by the HTTP sensor.
6. **`honeypot_session_end` is telemetry.** It never scores, so session length does not
   contribute to any lifecycle stage.

## Candidate work, in the order I would take it

No domain has been picked yet.

1. Add an ATT&CK rule for `http_attack` classes (finding 1). Smallest change, closes the only
   gap introduced by 1.0.0.
2. Classify HTTP uploads as uploads (finding 5).
3. Decide whether canary credentials are acceptable under the never-store invariant
   (finding 3).
