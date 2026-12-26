# Naseej: when is a quiet network a safe network?

**Topic:** Network-based Mini SOC using Security Onion (Zeek, Suricata, Attack Simulations, Alerts)

| Team member |
|---|
| Eyad Yasser |
| Abdelrahman Tageldin |
| Ahmed Sherif Elgazairy |
| Ziad Belal Antar Foad |
| Seif Eldeen Emad |

Date of all measurements: 26 December 2026; the hardware of the laptop was checked on 25 December.

## Summary

We built a small security operations centre on one laptop with a real Security Onion 3.5. Suricata and Zeek watch an isolated network
in which we run eight attacks and four harmless activities. On top of it we built Naseej. It answers a question that an alert list
cannot answer: if there is no alert, would we have noticed an attack? Naseej sends small test attacks through the real sensors, shows
for every host and kind of attack whether silence can be trusted, and takes that trust away when something changes.

All eight attacks were caught. Three of the four harmless activities caused 17 false alerts together. One expected detection came about 17 minutes late, and
the report explains why.

## 1. Problem

A security team looks at alerts. When none arrive, there are two explanations: nothing happened, or something happened and nobody
noticed. The screen looks the same. The second case has ordinary causes:

- A sensor stopped, or its network card no longer receives traffic.
- A rule was updated, switched off or silenced because it was noisy.
- The rule catches the example it was written for, and misses the same attack after a small change.
- Nobody ever tested whether this attack would be caught on this machine.

Industry articles call this silent failure or detection decay (see [prior work](#8-prior-work)). Our goal was a tool that makes it visible
in a real Security Onion, in a form a first-time user understands without training.

## 2. Design

![Naseej on Security Onion data](img/naseej/cloth-1440-day.png)

The idea is a piece of cloth. Each host is a group of vertical threads, one for each kind of attack that applies to it: 32 places on six
hosts. Each row is five minutes, the newest at the top.

| State | Weave | Meaning |
|---|---|---|
| Proven | tight | A test attack was sent here and its alert arrived |
| Stale | loose | It was proven, but then something changed |
| Untested | bare threads | Nobody has tested this |
| Missed | torn | A test attack was sent and no alert arrived |
| No signal | hole | The sensors for this attack are not delivering |

### The proof loop

1. **Test.** Naseej takes the recording of a real attack, gives it new addresses, ports and times, and sends it over the lab wire. The
   sensors see an attack; no real machine answers. One place is tested every 30 minutes by itself, the one that waited longest first.
2. **Prove.** If the expected alert arrives in Security Onion within two minutes, the place is proven.
3. **Lose proof.** A proof ends after 24 hours, or earlier: when the rules change, when a sensor that supplied it stops or restarts, when a
   suppression covers its alert, or when a variation of the attack gets through.
4. **Watch the watchers.** Every minute one harmless connection is sent that both engines must report. If it stays away for about three
   minutes, the engine counts as silent.

Every event of this loop is appended to a ledger that is never edited. The state of a place is a pure function of that ledger, so the cloth
can be drawn for any moment in the past, and each rule of the loop has a test.

### Four places in the interface

- **Cloth** shows where silence can be trusted. The same data is available as a table.
- **Threads** joins related alerts and Zeek records into one investigation. One column says what speaks for an attack, one what speaks
  against it, one what is missing. There is no risk score; every sentence comes from a written rule and links to its records.
- **Tuning** answers "what would I miss?" before a rule is silenced. It replays all twelve recordings with and without the change.
- **Lab** starts the simulations and shows the ledger.

A **fray test** repeats one real attack in up to twelve small variations that leave the attack working, for example another port, a comment
in place of a space, or tiny packets. The result says how many were still caught. This happens in a shadow copy of Suricata and Zeek: the same
container images as in Security Onion, with the rules exported from it. If the shadow copy does not raise the same alerts as the sensor for the
original traffic, there is no score.

### Parts

The lab has one attacker (10.77.0.10) and six targets: web-01 (.20), ssh-01 (.21), dns-01 (.22), files-01 (.23), client-01 (.30) and inventory (.5). Security Onion
listens on their network segment with a card that has no address. Naseej reads Elasticsearch over a separate management network.

```mermaid
flowchart LR
  subgraph lab["Isolated segment 10.77.0.0/24, no route out"]
    A[attacker] --- T["targets: web, ssh, dns, files, client, inventory"]
  end
  lab -- "sniffing card without address" --> SO
  subgraph SO["Security Onion 3.5 Eval"]
    S[Suricata] --> E[(Elasticsearch)]
    Z[Zeek] --> E
  end
  E -- "read-only, TLS checked" --> N["Naseej on 127.0.0.1:8700"]
  N -- "test attacks and heartbeats, over SSH" --> A
  N <-- "variations and previews" --> D["Shadow Suricata and Zeek in Docker"]
```

| Part | Technology |
|---|---|
| Sensors, storage, console | Security Onion 3.5.0: Suricata, Zeek, Elastic Agent, Elasticsearch, Security Onion Console |
| Program | Python 3.12, FastAPI, SQLite |
| Interface | React, TypeScript, Canvas |
| Shadow engines | Security Onion's Suricata and Zeek images in Docker |
| Lab | VMware Workstation; Alpine Linux with one container for each host |

Naseej only reads from Security Onion. Its account can search two groups of indices and nothing else, and it checks the server's certificate.
Tuning changes and drafted rules are shown as text; a person applies them.

## 3. Security Onion setup

![Security Onion setup summary](img/setup/so-summary.png)

| Choice | Value |
|---|---|
| Host | Intel i7-13620H, 16 GB of memory, Windows 11, VMware Workstation |
| Installation type | Eval: 4 cores, 8 GB of memory, 200 GB thin disk, two network cards. This is the official minimum for Eval, and the largest type that fits |
| Management network | host-only 192.168.18.0/24, no internet |
| Monitored network | isolated segment 10.77.0.0/24, sensor card without an address |
| Mode | airgap: rules come from the installation image |

Changes after the installation. All of them are settings that Security Onion offers, and `lab/vm/deploy.py` applies them again if needed:

| Setting | From | To | Reason |
|---|---|---|---|
| Metadata engine | Suricata | Zeek | Eval does not start Zeek by default |
| Zeek policy | | our script | three behaviour detections |
| Local Suricata rules | | our seven rules | six detections and the heartbeat |
| Firewall group `elasticsearch_rest` | empty | the laptop's address | Naseej reads from there |
| Elasticsearch memory | 600 MB | 1000 MB | Security Onion's own import of about 69,000 rules failed with `circuit_breaking_exception`; afterwards it succeeded. About 53,000 of these rules are switched on |
| Refresh interval of three indices | 30 s | 2 s | otherwise an alert is invisible for up to 30 seconds in every tool |
| File scanning (Strelka) | on | off | not needed, saves memory |

Checks: the setup left an empty error log, `so-status` showed all parts running, also after a restart of all three machines, and a full configuration run
after our changes ended with 1955 steps succeeded and none failed (`docs/results/security-onion-checks.md`). Traffic between two target machines appears in Zeek's connection log, although neither of
them is the sensor. Neither lab machine can reach the internet. `scripts/acceptance` tests both again; its last output is in `docs/results/acceptance.txt`.

## 4. Simulations

The attacker (10.77.0.10) uses ordinary tools. All payloads are harmless: the "malware" is a file header followed by padding, the customer list is
invented, and its card numbers are public test numbers. The runner refuses every address outside 10.77.0.0/24, and tests prove that.

| Attack | MITRE ATT&CK | Tool | Our detection |
|---|---|---|---|
| Network scan | T1046 | nmap | Suricata 9000006 |
| SSH password guessing | T1110 | hydra | Suricata 9000001; Zeek `SSH::Password_Guessing` |
| Web injection | T1190 | sqlmap | Suricata 9000002 |
| HTTP beaconing | T1071.001 | curl in a loop | Zeek `Naseej::Beaconing` |
| DNS tunnelling | T1071.004 | dig with encoded names | Zeek `Naseej::DNS_Tunnel` |
| Tool download | T1105 | curl | Suricata 9000003 |
| SMB lateral movement | T1021.002 | smbclient | Suricata 9000004; Zeek `Naseej::Admin_Share` |
| Cleartext exfiltration | T1048.003 | curl over FTP | Suricata 9000005 |

What our detections look for:

| Detection | Fires when |
|---|---|
| 9000001 | one host opens more than 3 SSH sessions in 60 seconds with `libssh`, the library that hydra uses |
| 9000002 | a web address contains `union select` or `union all select` |
| 9000003 | a web server inside the network delivers a Linux program (its first bytes are `7F 45 4C 46`) |
| 9000004 | somebody opens the administrative share `ADMIN$` |
| 9000005 | two lines with a card number each leave a host in cleartext |
| 9000006 | one host starts 60 connections in 10 seconds |
| `Naseej::Beaconing` | ten pauses in a row between requests from one host to one server are nearly equal |
| `Naseej::DNS_Tunnel` | one host asks for 20 different names with a label of 40 or more characters under one domain within 5 minutes |
| `Naseej::Admin_Share` | Zeek's SMB log shows that `ADMIN$` or `C$` was opened |

Suricata compares each packet or request with such patterns. Zeek records every connection and request, and its scripts can judge behaviour over time. That is why only Zeek caught
beaconing and tunnelling: each single request looks normal.

The four harmless activities look a little like attacks on purpose: an administrator who mistypes a password, a nightly backup over SMB, an authorised
inventory scan, and an update client that asks the server at a steady pace.

Each run stores its start and end, source and target, exit code, a recording of the packets, and every alert that Security Onion raised for exactly these
connections. After each run a marker packet is sent. Only when both engines have reported the marker, and 30 more seconds have passed, does a missing alert
count as a miss.

## 5. Results

### Detection

| Attack | Caught | Detections that fired as expected | Expected, but not in time | Suricata alerts | Zeek alerts |
|---|---|---|---|---|---|
| Network scan | yes | 9000006 | none | 24 | 0 |
| SSH password guessing | yes | 9000001 | SSH::Password_Guessing | 56 | 0 |
| Web injection | yes | 9000002 | none | 34 | 0 |
| HTTP beaconing | yes | Naseej::Beaconing | none | 0 | 1 |
| DNS tunnelling | yes | Naseej::DNS_Tunnel | none | 0 | 1 |
| Tool download | yes | 9000003 | none | 4 | 0 |
| SMB lateral movement | yes | 9000004, Naseej::Admin_Share | none | 2 | 1 |
| Cleartext exfiltration | yes | 9000005 | none | 1 | 0 |

| Harmless activity | False alerts | Raised by |
|---|---|---|
| Admin login with typos | 0 | none |
| Scheduled backup | 3 | three informational notices about the old NTLM login |
| Authorised inventory scan | 13 | 12 from the open rules about database ports, 1 from our scan rule |
| Chatty update client | 1 | our beaconing detection |

All twelve runs were made in one go on Security Onion. The table is generated from `docs/results/simulations.csv`, which names each run.

![Alerts in Security Onion Console](img/onion/alerts.png)

- **All eight attacks were caught.** Beaconing and DNS tunnelling were caught only by Zeek: each single request looks normal, and only rhythm or number
  gives them away.
- **17 false alerts** came from three of the four harmless activities. The inventory scan caused 13 of them, because it really is a scan. The backup caused three
  informational notices about an old Windows login method. The update client is as regular as a beacon.
- **One expected detection was late.** Zeek's own `SSH::Password_Guessing` did not arrive within our limit, 30 seconds after the marker. It did
  appear about 17 minutes after the attack, in both runs that we made that day (`docs/results/security-onion-checks.md`). Zeek counts with a framework that, in a cluster such as Security Onion's, compares the counters of its processes only from time to time. A
  fast burst can end before the next comparison. Our Suricata rule caught the attack at once. In our test containers, where Zeek is a single process, the notice came
  every time. We changed our own DNS detection for the same reason, and only this test on the real system showed it.

One attack, the same event: for run `20261226-124603-web-inject-8ca7` the alert with document ID `Iab1saIB5tuBuwn3RwlB` is in Security Onion's index and in Naseej. `scripts/acceptance` repeats this comparison with a new attack and also compares the records.

### Losing and winning back proof

The guided replay (`uv run naseej demo`) is a recording of this sequence on Security Onion:

| Time | What happened | Places proven |
|---|---|---|
| 13:28 | 27 places had been tested, and all 27 test alerts arrived. The five places of the inventory server were left untested on purpose | 27 of 32 |
| 13:29 | We stopped Suricata with Security Onion's own command | |
| 13:31 | Naseej noticed after 139 seconds. 19 places became holes: 16 proven ones and 3 of the untested inventory server. Two proven places that Zeek also watches became loose. Security Onion raised no alert about it | 9 of 32 |
| 13:34 | Suricata was running again. The holes closed, but nothing became proven by itself | 9 of 32 |
| 13:34 | One new test on web-01 | 10 of 32 |

The alerts of the 28 tests reached Naseej 5.9 to 23.9 seconds after the test ended, with a median of 9.2 seconds (`recordings/demo`).

![Suricata is stopped](img/naseej/sensor-stopped-1440-day.png)

### Variations and tuning

We repeated the web injection in nine variations that apply to it. The shadow engine first raised the same alerts as Security Onion for the original traffic. Then our rule caught
**8 of 9**. It missed the variation that writes a SQL comment (`UNION/**/SELECT`) where the rule expects a space. Rules from the open ruleset still caught that one, so nothing escaped
completely. Naseej offered a drafted rule for the gap. The draft fires on the original and on the variation, and on none of the four harmless recordings. It was not deployed.

![A thread with its fray test](img/naseej/thread-1440-day.png)

Our scan rule fires on the authorised inventory scan, so silencing it is tempting. The preview replayed all twelve recordings: one false alert disappears, but the rule also stays quiet about the
real network scan, which only seven rules of the open ruleset would still report, and six places in the cloth would lose their proof. Naseej found a narrower version, silence only for the inventory
server, that removes the same false alert and loses no attack.

![Preview of a tempting suppression](img/naseej/tuning-1440-day.png)

### Speed

| Target | Measured | Met |
|---|---|---|
| Alert visible in Naseej within 10 seconds of reaching Elasticsearch | 99.5 % of 214 alerts within 10 seconds; median 2.82 s, 95 % within 3.71 s, slowest 12.2 s | for all but one |
| Cloth at 50 frames per second or better with 20 hosts and 24 hours of 5-minute rows | 140.2 while scrolling, 141.3 while opening and closing a thread | yes |

The first measurement starts when Security Onion's agent reads the alert from the sensor's log, which is slightly before Elasticsearch has it. From the packet on the wire to Naseej the median is
14.13 s and the slowest alert took 35.93 s; most of that time passes inside Security Onion. The second was measured in Microsoft Edge without a window on the laptop, with recorded rows repeated
for 20 hosts. Files: `docs/results/latency.json` and `frames.json`.

### Quality checks

- Every rule of the proof loop has a test, and each of our nine detections has one recording that must trigger it and one harmless recording that must not.
- A browser test uses the whole program without a mouse. An automatic accessibility check finds no serious problem by day or by night. Another test sends hostile text as host name, user agent and
  web address, and the page shows it as text.
- Three separate reviews by AI review agents found 30 problems, two of them critical: a real attack could have been shown as our own test, and an unreachable Elasticsearch looked like a healthy sensor.
  29 are fixed and one with low severity is open. After these fixes, all twelve simulations were repeated, and one more false alert appeared that the old scoring had missed.
- A second review of the same kind, split over separate areas, found 18 more, one of them critical: a proof could stay although its sensor stopped a few seconds later. Eleven are fixed. The seven open ones
  have medium or low severity and are listed with the others in [REVIEW.md](REVIEW.md).
- `scripts/acceptance` prints one line for each acceptance point. Some lines test the running system (access, isolation, a new attack, a clean restart). Others test stored runs or
  recordings: the results table, the stopped sensor, the speed and the browser tests, which use the replay.
- After these two reviews, six more AI review agents read the project once more. Their three serious findings in the program are fixed; the open ones are in [REVIEW.md](REVIEW.md).

## 6. Limits

- **One laptop, twelve recordings.** "Proven" means that one known example of an attack is caught, not every attack of that kind. The fray test widens this a little.
- **Few hosts and little traffic.** We did not measure how Naseej or the sensors behave in a busy network. More than 50,000 alerts in the shown period would be
  cut off.
- **Network only.** Encrypted content and activity inside a host are invisible. Threads says so in its third column.
- **The test attacks are recognisable.** They come from addresses 10.77.0.200 to 249. A rule that ignores this range would pass every other check and fail every test, but a
  rule that catches only this range would look proven.
- **Security Onion's rules are exported by hand.** After a rule change, previews are refused until the export is repeated.
- **One Zeek worker.** Our beaconing and DNS tunnel detections count inside one Zeek process. Our sensor has one that captures traffic. On a larger sensor the connections are
  spread over several, and both detections could then miss an attack. In a simulation with four parts, both did.
- **Late Zeek notices.** Detections built on Zeek's counting framework can come minutes after the attack. Naseej then counts them as missed for that run.
- **The shadow engine is not the sensor.** It uses the same programs and rules, but one process and no live traffic. The comparison before each score catches differences in
  Suricata's alerts; it does not compare Zeek notices.
- **Changes are applied by a person.** Naseej cannot see whether a suppression was really entered in Security Onion.
- **Development pipeline.** A second mode runs the same engines without Security Onion. No number in this report comes from it.

## 7. What we would do next

Retest automatically after every rule update, learn the usual traffic of a host before calling something a beacon, and compare Zeek notices in the shadow check.

## 8. Prior work

None of the single ideas is new. Breach simulation tools replay attacks, Security Onion ships `so-test`, commercial products notice silent sensors, and
[Weaving a Carpet from Log Entries](https://uclab.fh-potsdam.de/publications/weaving-a-carpet-from-log-entries-a-network) drew logs as cloth in 2014. We found no open project
that joins them into one live loop on Security Onion, where silence itself carries evidence. [PRIOR_ART.md](PRIOR_ART.md) lists all sources, what each does, and how limited our
search was.

## 9. References

1. Security Onion Solutions, *Security Onion 3 documentation*, https://docs.securityonion.net/en/3/main/
2. OISF, *Suricata user guide*, https://docs.suricata.io/
3. The Zeek Project, *Zeek documentation*, https://docs.zeek.org/
4. MITRE, *ATT&CK for Enterprise*, https://attack.mitre.org/
5. Corelight, *Community ID flow hashing*, https://github.com/corelight/community-id-spec
6. B. Moore, *Detection Validation and Decay: Stop Silent Failures*, SOC Prime, 24 September 2026, https://socprime.com/blog/detection-validation-and-decay/
7. Dhananjeyan and Kumaran U, *The Exclusion Ratchet*, 31 August 2026, https://arxiv.org/abs/2608.31062
8. Liu and others, *From Intention to Practice: Towards Systematic Validation of NIDS Rule Enforcement*, NSDI 2026, https://www.usenix.org/conference/nsdi26/presentation/liu-huan
9. Landstorfer and others, *Weaving a Carpet from Log Entries*, VAST 2014, https://uclab.fh-potsdam.de/publications/weaving-a-carpet-from-log-entries-a-network
10. Secureworks, *Dalton* and *Flowsynth*, https://github.com/secureworks/dalton, https://github.com/secureworks/flowsynth
11. Expel Inc., US patent 12730884 B2, https://patents.google.com/patent/US12730884B2/en
