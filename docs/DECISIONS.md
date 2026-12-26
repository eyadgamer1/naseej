# Decisions

| # | Choice | Reason | How to reverse |
|---|---|---|---|
| 2 | Security Onion Eval, 8 GB | The laptop has 16 GB of memory | Edit the VM settings; Standalone needs a reinstall |
| 3 | ISO and VM disks live in `D:\NaseejLab` | C: has 15 GB free | Move the folder and re-register the VMs |
| 4 | VMware Workstation | Already installed and suitable | Recreate the VMs in another hypervisor |
| 5 | Release 3.5.0-20261222 | Newer build of the 3.5.0 named in the brief | Download another ISO |
| 6 | Shadow engines are Security Onion's own Suricata and Zeek 3.5.0 images, pinned by digest | Same binaries as the sensor, so parity is as close as it can be | Change the image names in `backend/naseej/config.py` |
| 7 | Packets are built with dpkt, not Scapy | Small, fast and enough for replay; Scapy adds a large attack surface to a parser of hostile files | Rewrite `backend/naseej/pcap.py` |
| 8 | Our own very small vulnerable web shop | Known behaviour and one deliberate hole; public training apps are larger than the lab machines | Change the `web` role in `lab/image` |
| 9 | Two labs from one image: containers on Docker Desktop for development, and two Alpine machines for Security Onion | Development does not need the 8 GB machine running | Set `NASEEJ_SOURCE` |
| 10 | Every lab container on the Alpine machines owns one real virtual network card | Traffic between two targets then crosses the segment that Security Onion listens to, instead of staying inside one machine | Edit `lab/vm/vm.py` and `lab/vm/start-lab.sh` |
| 11 | Lab machines are built from Alpine cloud images over a temporary NAT card, which is removed afterwards | No route out exists while attacks run; checked by ping from both machines | `lab/vm/build_lab.py` |
| 12 | Security Onion was installed in airgap mode with a host-only management network | No detection data or test traffic leaves the computer; rules come from the ISO | Reinstall in standard mode |
| 14 | Naseej drives Docker on the lab machines through SSH | No Docker port is opened on the network | `backend/naseej/lab.py` |
| 15 | Test packets are raw frames sent from the tap container (`lab/image/send.py`) | The addresses belong to no machine, so real hosts never answer a replay | Replace `Lab.send` |
| 16 | Test peers use 10.77.0.200 to .249, heartbeats .251 and .252 | Never used by a lab machine, so a label can be checked by address, port and time | `backend/naseej/canary.py` |
| 17 | A heartbeat every minute, one TCP connection that both engines must report | Silence of one engine becomes visible without asking the engine itself | `NASEEJ_HEARTBEAT_EVERY` |
| 18 | `down` hides every other state while a sensor is silent, and proof does not come back by itself afterwards | Nobody watched during the gap | `backend/naseej/proof.py` |
| 19 | A variation that escapes detection removes the proof of that cell | The exact attack is caught, but a small change is not | `fray_gap` in `proof.py` |
| 20 | Shadow Suricata runs with `--runmode single`, and sees every capture two hours after the previous one | Rate limits depend on flow order and on earlier traffic; results must repeat | `backend/naseej/engine.py` |
| 21 | Previews test a suppression on a reduced rule file that holds the rules known to fire on the library | A full reload takes half a minute; the reduced file is checked against the full one | `backend/naseej/regret.py` |
| 22 | In the cloth, each technique that applies to a host is one strand; own tests are cross stitches, alerts are knots | Tests are labelled and never hidden | `frontend/src/cloth` |
| 23 | `naseej demo` replays recorded runs and says so on screen | Works without a lab, as the brief asks for a backup | `backend/naseej/replay.py` |
| 24 | VMs are paused, not suspended, when drive D: runs low | Suspending needs 8 GB of the space that is missing | `lab/vm/watch_disk.py` |
| 25 | The verified ISO was deleted after setup | D: had reached 0 bytes free | `uv run python lab/fetch_iso.py` |
| 26 | Zeek is the metadata engine; Eval's default is Suricata | The project needs Zeek, and it is a documented setting | Set `global.mdengine` to `SURICATA` |
| 27 | Strelka (file scanning) is off | Not used here; the machine has the minimum memory | `strelka.*.enabled` in the minion settings |
| 28 | Elasticsearch heap is 1000 MB; setup chose 600 MB | Security Onion's own rule import failed with `circuit_breaking_exception` | `elasticsearch.esheap` |
| 29 | Zeek and alert indices refresh every 2 seconds instead of 30 | An alert would otherwise stay invisible for up to 30 seconds in every tool | `refresh_interval` in the index settings |
| 30 | Our Suricata rules enter through Security Onion's local rule repository, our Zeek script through its custom policy folder | Both are the documented ways, so updates keep them | Remove the files and run a highstate |
| 31 | Naseej reads the sensor's original record from the `message` field | It is unchanged by ingest pipelines, so both sources share one parser | `backend/naseej/elastic.py` |
| 32 | After each captured run Naseej sends a marker packet and waits until both engines reported it | Without it a slow alert could be counted as a miss, or a late false alert as silence | `ElasticSource.observe` |
| 33 | A restart of one engine is inferred from a test packet that only the other engine saw | Security Onion does not store sensor restarts where a read-only user can see them | `ElasticSource.restarts` |
| 34 | A Zeek notice that names only a one-time test address is labelled as our test for up to 32 minutes | Zeek's SSH notice comes about 17 minutes late on Security Onion and looked like a new attack. Alerts with ports still need the exact flow | `LATE_NOTICE` in `backend/naseej/canary.py` |
| 35 | Our DNS tunnel detection counts in each Zeek worker instead of using SumStats | In the cluster on Security Onion, SumStats missed a short burst | `detections/zeek/naseej.zeek` |
| 36 | A run is not scored unless both engines reported the marker, and harmless runs wait 30 more seconds | The first scoring missed a late false alert | `ElasticSource.observe` |
