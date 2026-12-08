<!--
title: Attacker lifecycle coverage
audience: operator
status: draft
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-12-07
-->

# Attacker lifecycle coverage

This page maps the stages of an intrusion to the evidence Propolis 1.0.0 produces for each
one, and says plainly where there is none. It answers the six questions the scope-expansion
brief's section 14 asks of every stage:

1. What Propolis observes now.
2. Which sensors provide that evidence.
3. Which decoys or sensors would add coverage.
4. Which behaviors stay invisible.
5. What evidence supports a classification.
6. What stays an inference rather than a finding.

It is a draft. No code changed to produce it; every claim is read from the source or the rule
table.

## Vocabulary

- **Observed**: a sensor records the behavior itself, as an event.
- **Inferred**: the behavior is derived from events by a tagging rule, a signal or the campaign
  indexer. A tag is a fixed rule matched against one event's evidence. It shows the evidence is
  consistent with a technique. It does not show the actor intended the technique or that it
  worked (`docs/reference/attack-tagging.md`).
- **Invisible**: nothing records it, because a honeypot never sees that part of an intrusion.

## Matrix version

The tactic names below are ATT&CK Enterprise **v20.1**, read from attack.mitre.org on
2026-12-07. Two changes since v19.2 matter here. The tactic Defense Evasion no longer
appears in the Enterprise tactic list: **Stealth** (TA0005) holds T1070.004, and a separate
**Defense Impairment** (TA0112) holds T1222.002, T1685 and T1686. Every one of the 21
technique ids in `crates/review/src/attack/rules.rs#RULES` is still present in v20.1 with the
name the rule table uses. The code and `docs/reference/attack-tagging.md` still say v19.2
(`crates/review/src/attack/rules.rs#MATRIX_VERSION`); updating that version is a separate
change, tracked below.

## What the tagger covers today

The rule table has 29 rules over 21 technique ids: T1005, T1033, T1037.004, T1053.003,
T1057, T1059, T1059.004, T1070.004, T1082, T1083, T1098, T1098.004, T1105, T1110, T1136,
T1190, T1222.002, T1496.001, T1543.002, T1685 and T1686. It reads commands from the shell and
database sensors, downloads and uploads, the `ssh_brute_force` signal and the HTTP sensor's
attack classes.

Which sensors give command text is narrower than the sensor list suggests:

| Sensor | What it records for the lifecycle |
| --- | --- |
| `ssh`, `telnet` | Logins, shell commands (parsed into commands by the tagger), downloads, uploads |
| `postgresql` | Logins and every simple query |
| `redis` | Logins and the commands the sensor records (`CONFIG SET dir`/`dbfilename`, `SET`, `SLAVEOF`/`REPLICAOF`, `EVAL`, `SCRIPT`) |
| `mysql`, `mssql`, `mongodb`, `vnc` | The login only; nothing after it |
| `http` | The request, with `http_attack` classes (four exploit classes plus two untagged) |
| `ftp`, `smtp`, `tftp`, `mqtt`, `dns` | Protocol events and captured uploads where the protocol has them |
| `adb` | A shell, but Android's, which the Enterprise matrix does not cover, so its events are not tagged; push uploads are captured |
| `catchall` | Connection probes and payload bytes on unassigned ports |

## Stage by stage

The verdict is one of Covered, Partial, Weak, Limited by design or Invisible.

| Stage (v20.1 tactic) | Observed, and by which sensor | Inferred as | Verdict |
| --- | --- | --- | --- |
| Reconnaissance (TA0043) | A connection or datagram on any sensor, including `catchall` | Sweep and scanner grouping in campaigns | Covered for contact from outside |
| Initial access (TA0001) | Credential attempts and authenticated sessions (`ssh`, `telnet`, `redis`, databases), HTTP requests (`http`) | T1190 for the four HTTP exploit classes; confirmed-real scoring on authenticated TCP honeypot sessions | Covered |
| Execution (TA0002) | Shell commands (`ssh`, `telnet`), SQL (`postgresql`), Redis commands | T1059, T1059.004 | Covered for shells and PostgreSQL and Redis |
| Persistence (TA0003) | The commands that write keys, users, cron entries, units and RC scripts | T1098, T1098.004, T1136, T1053.003, T1543.002, T1037.004 | Covered |
| Privilege escalation (TA0004) | Attempted commands only | T1098.004, T1053.003, T1543.002 and T1037.004 also sit under this tactic, but nothing infers an escalation | Weak |
| Stealth (TA0005) | File deletion commands | T1070.004 | Partial |
| Defense impairment (TA0112) | Firewall, security-tool and permission commands | T1686, T1685, T1222.002 | Partial |
| Credential access (TA0006) | Passwords tried (never stored); reads of fake `/etc/shadow` | T1110 from the `ssh_brute_force` signal only | Limited by design |
| Discovery (TA0007) | Enumeration commands | T1033, T1057, T1082, T1083 | Covered for host discovery |
| Lateral movement (TA0008) | Nothing | Nothing | Invisible |
| Collection (TA0009) | SQL file reads on `postgresql` | T1005 | Partial |
| Command and control (TA0011) | A second-stage download request (`ssh`, `telnet`) | T1105 | Partial |
| Exfiltration (TA0010) | Captured uploads on every sensor; `adb` pushes are captured but not tagged | Upload tagging (not `adb`) | Partial |
| Impact (TA0040) | Mining indicators in captured scripts and samples | T1496.001 | Partial |

The ATT&CK tactic is a label for the technique, not a property of the event: one tag can
belong to several tactics, which is why the persistence techniques also appear under
privilege escalation.

## Per stage: what would add coverage, and what supports a classification

Each entry answers questions 3 to 6 for one stage. "Decoy" means something a source can find
and use inside the honeypot.

### Reconnaissance

- **Would add coverage:** nothing at the honeypot. Activity before the first packet is not
  visible from the receiving side.
- **Supports a classification:** several sensors contacted by one source in a short window.
- **Stays inference:** that the contacts are one campaign, and the tool behind them. Two
  sources on one hosting provider are not related for that reason alone.

### Initial access

- **Would add coverage:** sensors that record commands after login on `mysql`, `mssql`,
  `mongodb` and `vnc`, which answer the login and record nothing after it
  (`crates/review/src/attack/rules.rs#SQL_SENSORS` already names the SQL ones). Classifying
  HTTP uploads as uploads (finding 5).
- **Supports a classification:** an `http_attack` class on the request, or an accepted
  credential followed by a command.
- **Stays inference:** whether the exploit would have worked on a real host. The sensors accept
  any credential, so a successful login is a property of the decoy, not a finding about the
  source's skill.

### Execution

- **Would add coverage:** a Windows decoy (SMB, WinRM, RDP). Windows shell techniques have no
  sensor behind them.
- **Supports a classification:** the parsed command, with the token the rule matched. A rule
  looks at a command's name, operands and redirection targets, never a substring.
- **Stays inference:** that the command did what it names. The fake shell cannot run everything,
  and a command it does not model is recorded but not completed.

### Persistence

- **Would add coverage:** a decoy host whose changes persist between sessions, so a planted key
  or cron entry can be seen to survive. Today every session gets a fresh snapshot, so a
  persistence command is observed and never confirmed.
- **Supports a classification:** a write to a known path, matched on the exact path.
- **Stays inference:** persistence achieved. The tag says the write was attempted.

### Privilege escalation

- **Would add coverage:** a decoy with a local escalation path to observe (a planted setuid
  binary or a writable service), plus rules for `sudo`, `su` and setuid abuse.
- **Supports a classification:** none today beyond the persistence techniques that share the
  tactic.
- **Stays inference:** all of it. Whether an escalation would have worked is not observable on a
  host that cannot be escalated.

### Stealth and defense impairment

- **Would add coverage:** rules for history clearing (`unset HISTFILE`, `history -c`) and log
  truncation, which the rule table does not match. The matrix now has T1690 Prevent Command
  History Logging under Defense Impairment for the first.
- **Supports a classification:** the command and its first operand.
- **Stays inference:** that evidence was removed. The fake host's logs are not the attacker's
  target.

### Credential access

- **Would add coverage:** synthetic canary credentials planted where a source would read them
  (see finding 3), and a rule for reads of credential files such as `/etc/shadow`, which is
  served from the fake filesystem with a synthetic root hash
  (`crates/sensor-framework/src/etc.rs`) and tagged by no rule today.
- **Supports a classification:** a command reading a credential path, and later a login
  with a planted credential, joined by the canary id.
- **Stays inference:** that two sources share a credential. Passwords are never stored, by
  design, so reuse cannot be correlated.

### Discovery

- **Would add coverage:** network discovery beyond the host (`ip`, `arp`, `nmap`-style
  commands), which no rule reads.
- **Supports a classification:** the command in command position.
- **Stays inference:** the purpose. `ls` and `ps` are also what a curious human types.

### Lateral movement

- **Would add coverage:** a second decoy host a source can reach from the first, and planted
  material that points to it. This is the section 1 and section 2 proposals in the brief
  (enterprise simulation, canary artifacts). Without them there is no second host to move to.
- **Supports a classification:** a canary credential discovered on one decoy and used on
  another.
- **Stays inference:** movement intent; a planted credential used on another decoy proves reuse
  of that credential, not an operator's plan.

### Collection

- **Would add coverage:** planted documents and archives for a source to read or stage, and
  rules for `tar`, `zip` and `scp` out.
- **Supports a classification:** a file read command on a known path, or a SQL read function.
- **Stays inference:** collection staged off the host.

### Command and control

- **Would add coverage:** a decoy that lets a fetched second stage run in a contained
  environment, so the channel it opens can be seen. Today only the download request is
  recorded.
- **Supports a classification:** the URL or command, and the captured sample's SHA-256.
- **Stays inference:** that a download is command and control rather than staging.

### Exfiltration

- **Would add coverage:** HTTP upload classification (finding 5), and a decoy that holds data
  worth taking.
- **Supports a classification:** a captured upload with its hash and the originating session.
- **Stays inference:** that an upload is exfiltration and not tool delivery. The tag cannot tell
  direction of intent.

### Impact

- **Would add coverage:** none worth building. Impact on a real host is outside what a decoy
  sees.
- **Supports a classification:** a mining indicator in a captured script, matched to a rule id.
- **Stays inference:** real resource use.

## Findings

1. **HTTP attack tags were read by no ATT&CK rule; now they are.** `metadata.http_attack` is
   written by `sensor-http` and used by the origin table
   (`crates/sensor-wire/src/origin.rs#SENSORS`). The `http-exploit-attempt` rule tags the four
   exploit classes with T1190; `sensitive_file` and `scanner_ua` are left untagged on purpose
   (`docs/reference/attack-tagging.md`). Closed in the unreleased tree.
2. **No lateral-movement evidence exists.** That is a property of a single-host honeypot, not
   a defect, but the lifecycle view should say so rather than imply coverage.
3. **Credential reuse cannot be correlated.** Passwords are never stored, which is a
   deliberate invariant. Correlating reuse would need synthetic canary credentials issued by
   the sensors, and that is a design decision for the operator.
4. **Credential discovery in the fake filesystem is not tagged.** Traced against the source:
   the fake host holds `/etc/shadow` with a synthetic root hash and an empty `/root/.ssh`
   (`crates/sensor-framework/src/fakefs.rs`), and the rule table has no rule for reading
   credential files (no T1552 or T1003 ids). A source that reads them leaves a
   `honeypot_command_exec` event and no tag.
5. **Exfiltration over HTTP** is untagged because upload forms are not classified as uploads
   by the HTTP sensor.
6. **`honeypot_session_end` is telemetry.** It never scores, so session length does not
   contribute to any lifecycle stage.
7. **The matrix version in the code is behind.** `MATRIX_VERSION` says v19.2; the current
   release is v20.1. Every technique id still resolves, but the tactic names changed (Stealth,
   Defense Impairment), so the prose in `docs/reference/attack-tagging.md` about v19 is stale.

## Candidate work

1. Done: an ATT&CK rule for `http_attack` classes (finding 1).
2. Classify HTTP uploads as uploads (finding 5).
3. Decide whether canary credentials are acceptable under the never-store invariant
   (finding 3).
4. Update `MATRIX_VERSION` and `docs/reference/attack-tagging.md` to v20.1 (finding 7); the
   ids need no change.
5. Add a rule for reads of credential files (finding 4), if the operator wants that stage tagged.
