# Naseej

**Naseej shows whether you can trust the silence of a network sensor.**

![Recorded run: Suricata is stopped, checks turn to "Sensor off", and only a new test brings protection back](docs/img/gif/proof-loop.gif)

*Recorded run on Security Onion, 26 December 2026. Suricata is stopped, checks turn to "Sensor off", and only a new test
brings protection back.*

Naseej (نسيج) is Arabic for "weave". It is a university project: a small security operations centre on one laptop, built on
[Security Onion](https://securityonion.net/) with Zeek, Suricata, attack simulations and alerts.

## The problem

A security monitor raises alerts. When it is quiet, there are two possible reasons: nothing happened, or an attack was missed. An alert
list looks the same in both cases. A stopped sensor, a changed rule or a muted alert can make a network look safe.

## The idea

Naseej sends small, harmless test attacks through the real sensors and checks that the alert arrives. One table shows the answer:
devices are rows, attacks are columns, and each cell has one of five words.

| Word | Meaning |
|---|---|
| **Protected** | We sent a test attack and the alert arrived. We would notice this attack |
| **Test again** | This worked before, but the test is too old or something changed |
| **Not tested** | Nobody has tested this yet |
| **Missed** | We sent a test attack and no alert arrived in time |
| **Sensor off** | The sensor for this attack is not sending data |

"Protected" is about noticing an attack, not about blocking it.

## How it works

```mermaid
flowchart LR
  A["Attacker<br/>8 attacks, 4 harmless activities"] -->|traffic| T["6 target hosts<br/>isolated network"]
  A -.->|copy of the traffic| S
  A -.->|copy of the traffic| Z
  subgraph SO["Security Onion 3.5"]
    S["Suricata<br/>rules"] --> E[("Elasticsearch")]
    Z["Zeek<br/>records and scripts"] --> E
  end
  E -->|read-only, TLS checked| N["Naseej<br/>127.0.0.1:8700"]
  N -->|test attacks and test packets| A
  N <-->|variations and previews| D["Shadow Suricata and Zeek<br/>in Docker"]
```

1. Suricata compares the traffic with rules. Zeek records every connection, and its scripts judge behaviour over time.
2. Security Onion stores both in Elasticsearch. Naseej reads them with a read-only account.
3. Naseej sends test attacks and a regular test packet. If a test packet does not arrive, the proof ends.
4. A second copy of both sensors runs in Docker. Experiments happen there, not on the live sensor.

## Features

All pictures show recorded runs in our lab.

### Status: what would be noticed right now

![The status table: 27 of 32 checks are protected](docs/img/simple/status.png)

Here, 27 of 32 checks are protected. The five checks of the inventory server were left untested on purpose.

### Quiet proof: silence is checked, not assumed

![Suricata is off, and the checks that depend on it say "Sensor off"](docs/img/simple/sensor-off.png)

We stopped Suricata. Naseej noticed after 139 seconds, and 19 checks turned to "Sensor off". No alert about it appeared in Security Onion's alert
list. When the sensor came back, the protection did not. It needs a new test.

### Cloth: the same checks over time

![The cloth: one line for each check, the newest time at the top](docs/img/simple/cloth.png)

Naseej (weave) draws the history as a cloth. Tight weave means protected, a hole means that a sensor was off, and a red knot is a group of alerts.

### Thread: one attack, one story

![An alert group: what points to an attack and what points to something harmless](docs/img/simple/alerts.png)

Naseej joins the alerts of one attack with the matching Zeek records. It shows what points to an attack, what points to something harmless, and what
is not known. Fixed rules write every sentence. There is no AI and no risk score in the program.

### Fray test: would a small change get past the rule?

![Recorded run: the fray test on a web injection](docs/img/gif/fray-test.gif)

*Recorded run.* Naseej repeats a recorded attack in small variations. Our web injection rule caught 8 of 9. It missed SQL comments in place of
spaces. A rule from the open ruleset still caught that one.

### Regret preview: what would you miss if you mute this rule?

![Recorded run: preview of muting the scan rule](docs/img/gif/regret-preview.gif)

*Recorded run.* Before you mute a rule, Naseej replays the test set. Muting our scan rule everywhere removes one false alert, but the
rule also stops reporting a real scan. Muting it only for the inventory server removes the same false alert and loses no attack in the test set.

## The lab

| Part | Role |
|---|---|
| Security Onion 3.5 (Eval) | Collects, stores and shows the alerts and records |
| Suricata | About 53,000 active rules from Security Onion, and 6 detection rules of our own |
| Zeek | Connection records, and 3 detections of our own: beaconing, DNS tunnelling, administrative shares |
| Attacker and 6 targets | An isolated network, `10.77.0.0/24`, without a way to the internet |

![Alerts from our simulations in the Security Onion console](docs/img/onion/alerts.png)

### Simulations and results

We used common tools with harmless payloads. The runner refuses targets outside the lab network.

| Attack | ATT&CK | Tool | Caught by our |
|---|---|---|---|
| Network scan | T1046 | nmap | Suricata rule |
| SSH password guessing | T1110 | hydra | Suricata rule |
| Web injection | T1190 | sqlmap | Suricata rule |
| Tool download | T1105 | curl | Suricata rule |
| Cleartext exfiltration | T1048.003 | curl over FTP | Suricata rule |
| SMB lateral movement | T1021.002 | smbclient | Suricata rule and Zeek script |
| HTTP beaconing | T1071.001 | curl in a loop | Zeek script only |
| DNS tunnelling | T1071.004 | dig | Zeek script only |

| Measured on 26 December 2026 | Result |
|---|---|
| Attacks caught | 8 of 8 |
| False alerts from 4 harmless activities | **17**: inventory scan 13, backup 3, update client 1, mistyped password 0 |
| Expected but late | Zeek's own SSH guessing notice came about 17 minutes after the attack |
| Delay from Security Onion's agent to Naseej | median 2.82 s, slowest 12.2 s; 99.5 % of 214 alerts within 10 s |
| Delay from the packet to Naseej | median 14.13 s, slowest 35.93 s |
| Drawing speed, 20 hosts and 288 rows | 140 frames per second |

The numbers come from [stored results](docs/results). The [report](docs/REPORT.md) explains how they were measured.

## Setup

### Replay, without a lab

You need Python 3.12, [uv](https://docs.astral.sh/uv/) and Node 22 or newer.

```powershell
cd frontend; npm ci; npm run build; cd ..
uv sync
uv run naseej demo        # http://127.0.0.1:8700
```

### Full lab

You need Windows, VMware Workstation, Docker Desktop, 16 GB of memory and about 70 GB of free disk space.

1. Install Security Onion 3.5 as an Eval machine with two network cards: one for management, one on the lab network.
   `lab/fetch_iso.py` downloads the image and `lab/vm/vm.py` creates the machine. Check the signature of the image before use.
2. Build the attacker and the targets. The four commands are at the top of `lab/vm/build_lab.py`.
3. Prepare Security Onion:

   ```powershell
   uv run python lab/vm/deploy.py settings   # Zeek, our detections, one firewall rule
   uv run python lab/vm/deploy.py reader     # read-only account and certificate, stored in .env
   uv run python lab/vm/deploy.py rules      # the active rules, for the shadow sensor
   ```

4. Add `NASEEJ_SOURCE=security-onion` to `.env`. Without it, Naseej uses the same sensors in Docker, without Security Onion. Every
   page names its data source.

## Run

```powershell
uv run python lab/vm/vm.py start so       # wait five minutes, then: start attacker, start targets
uv run naseej up                          # http://127.0.0.1:8700
uv run naseej doctor                      # what is missing, and how to fix it
uv run naseej sim run web-inject          # one simulation, or: all
uv run naseej down
```

## Tests

```powershell
uv run pytest -m "not engine"             # needs no lab
uv run pytest                             # also runs both sensors, needs Docker
cd frontend; npm test; npx playwright test
```

`scripts/acceptance` checks the project on the running lab. Its [last output](docs/results/acceptance.txt) is stored. It also reads planning
notes that are not part of the public repository, so three of its lines fail in a fresh copy.

## Project structure

| Folder | Content |
|---|---|
| `backend/naseej` | The program: reading, proof, threads, fray test, preview, API |
| `frontend` | The interface: React and Canvas |
| `detections` | Our Suricata rules and Zeek scripts |
| `scenarios`, `pcaps` | Attacks and harmless activities, and their recordings |
| `lab` | Machines, services and setup scripts |
| `recordings` | The recorded run for the replay |
| `docs` | [Report](docs/REPORT.md), [decisions](docs/DECISIONS.md), [reviews](docs/REVIEW.md), results and pictures |

## Troubleshooting

| What you see | What to do |
|---|---|
| Anything unclear | `uv run naseej doctor` names the problem and the fix |
| Every place has a hole | No test packet arrives. Check that all three machines run |
| "The rules in Security Onion changed" | Run `deploy.py rules` again |
| "Suricata is not running" in a test or preview | Start Docker Desktop. The shadow sensor needs about 1.5 GB of memory |

## Known limits

- "Proven" means that one known example of an attack was caught. It does not mean that every attack of that kind would be.
- We tested one laptop, six hosts and little traffic. We did not measure a busy network.
- Our beaconing and DNS tunnelling scripts count inside one Zeek worker. A sensor with several workers can miss them.
- Naseej sees the network only, not what happens inside the hosts.
- If Security Onion is very slow, a test can be reported as missed although the alert comes later.
- Test attacks create real alerts in Security Onion. Naseej labels them; the Security Onion console does not.
- Some review findings are still open. They are listed in the [review log](docs/REVIEW.md).

## Prior work

The single ideas are not new. Breach simulation tools replay attacks, Security Onion includes `so-test`, commercial products watch for
silent sensors, and [Weaving a Carpet from Log Entries](https://uclab.fh-potsdam.de/publications/weaving-a-carpet-from-log-entries-a-network)
showed logs as cloth in 2014. Naseej combines such ideas in one loop on Security Onion. [Prior work](docs/PRIOR_ART.md) lists the sources and
the limits of our search.

## Team

Eyad Yasser, Abdelrahman Tageldin, Ahmed Sherif Elgazairy, Ziad Belal Antar Foad, Seif Eldeen Emad.

AI tools assisted the development: an AI coding assistant did much of the building, and AI agents reviewed the code.
