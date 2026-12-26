# Reviews

Three independent AI review agents read the code on 2026-12-26: one for Python correctness, one for security, one for failures that stay silent. They changed nothing. Findings that two of them reported appear once. Every fix that names a test file has a test there that failed before the fix. Numbers 31 to 48 come from a second review on the same day, in which separate reviewers each checked one area.

| # | Severity | Finding | Fix | Status |
|---|---|---|---|---|
| 1 | Critical | A real alert within ten minutes of one of our own tests on the same host joined its thread and was shown as our test | Threads are grouped by source and test run (`test_threads.py`) | Fixed |
| 2 | Critical | When Elasticsearch could not be read, no gap was recorded and the sensors looked healthy | The heartbeat check runs even when reading fails (`test_api.py`) | Fixed |
| 3 | High | A run was scored as "0 false alerts" while an engine was stopped | Both sources refuse to score such a run (`test_elastic.py`, `test_engine_unit.py`) | Fixed |
| 4 | High | Records that could not be read were dropped without a word | They are counted in the ledger and shown in Lab (`test_elastic.py`) | Fixed |
| 5 | High | A search that timed out or lost a shard counted as complete | It is an error now, and the position does not move (`test_elastic.py`) | Fixed |
| 6 | High | A flood of connections pushed older alerts out of the view | Alerts are read separately from Zeek records (`test_api.py`) | Fixed |
| 7 | High | A sensor whose clock ran ahead looked healthy long after it stopped | Test packets from the future are not a sign of life (`test_api.py`) | Fixed |
| 8 | High | After an undo or an expiry nothing said that Security Onion still had the suppression | The instruction stays on the Tuning page (`test_api.py`) | Fixed |
| 9 | High | When loading failed, the old cloth stayed without a warning | A warning is shown above old data, and requests end after 60 seconds | Fixed |
| 10 | High | After a rule change in Security Onion a retest used the old exported rules and said "hides nothing new" | Previews and retests are refused until the rules are exported again (`test_api.py`) | Fixed |
| 11 | High | The baseline for previews was made with active suppressions loaded | It is made on an engine without any (`test_regret.py`) | Fixed |
| 12 | High | Our own heartbeat in a capture made the comparison with the sensor fail, so there was no fray score | It is left out of the comparison (`test_fray.py`) | Fixed |
| 13 | Medium | A failed reload of suppressions was never tried again | It is repeated every five seconds until it works (`test_engine_unit.py`) | Fixed |
| 14 | Medium | A place looked fully proven although one attacker address was silenced | The sentence names the address (`test_api.py`) | Fixed |
| 15 | Medium | An engine never heard from was shown as heard a moment ago | It says that nothing has arrived yet (`test_health.py`) | Fixed |
| 16 | Medium | One reading position for both engines could skip alerts of the slower one | Each engine has its own (`test_elastic.py`) | Fixed |
| 17 | Medium | An outage shorter than one row was not drawn | A finished row with any outage is a hole (`test_api.py`) | Fixed |
| 18 | Medium | In a replay, two moments within ten seconds showed the same cloth | Past moments are never rounded (`test_api.py`) | Fixed |
| 19 | Medium | Harmless runs did not wait for late alerts, so false alerts could be missed | They wait 30 seconds after the marker (`test_elastic.py`) | Fixed |
| 20 | Medium | A restart was recorded when it was noticed, which could cost a newer proof | It carries the time it happened (`test_engine_unit.py`) | Fixed |
| 21 | Medium | `naseej down` could end an unrelated program that inherited the process number | It checks first that something answers on Naseej's port (`test_engine_unit.py`) | Fixed |
| 22 | Medium | Any alert from the heartbeat address and port was hidden | Only our own rule number and Zeek's plain records count as heartbeat (`test_threads.py`) | Fixed |
| 23 | Medium | A real DNS tunnel under the domain of one of our tests would not be reported | The name server is part of the key | Fixed |
| 24 | Medium | A TCP stream with a missing piece could block the worker for minutes | At most 200 pieces wait (`test_pcap.py`) | Fixed |
| 25 | Low | Another website could make the server do expensive work | Cross-site requests get 403 (`test_api.py`) | Fixed |
| 26 | Low | The lab password could end up in a stored error text | It is removed before storing (`test_sim.py`) | Fixed |
| 27 | Low | Some spellings of an outside target passed the guard | `host:port`, `host/path`, `user@host` and `--option=host` are checked (`test_sim.py`) | Fixed |
| 28 | Low | A capture had no size limit while it was copied | It is cut just above the limit, and the reader then refuses it | Fixed |
| 29 | Low | Two threads could start the same engine at once, or bring back an ended suppression | Both steps hold a lock | Fixed |
| 30 | Low | More than 10,000 documents in the same millisecond would stop the reading | Not changed. The heartbeat would then be missing, so the cloth shows a hole and not a calm network | Open |
| 31 | Critical | A proof could stay although the sensor stopped seconds after it, because a gap starts at the last heartbeat | An open gap now takes the proof away (`test_proof.py`) | Fixed |
| 32 | High | A rule change, restart or suppression while a test was on its way did not touch its proof | A proof counts from the moment its test was sent (`test_proof.py`) | Fixed |
| 33 | High | The replay said "8 of 9" while the panel showed no fray test, because it asked for another alert of the same rule | A result is found from every alert of the same rule and recording (`test_api.py`, browser test) | Fixed |
| 34 | High | A thread said "1000 different ports"; it was 200 ports on 5 hosts | Ports and hosts are counted apart (`test_threads.py`) | Fixed |
| 35 | High | A thread could quote traffic of another test in the same minute as evidence | Records of other tests are left out (`test_threads.py`) | Fixed |
| 36 | High | A preview ignored suppressions that were already active, so two together could hide an attack unseen | Active ones are part of the replay (`test_regret.py`) | Fixed |
| 37 | Medium | The guard accepted text around a lab address, address patterns and hexadecimal addresses | Refused (`test_sim.py`). The isolated network stays the real boundary | Fixed |
| 38 | Medium | A failed draft rule test threw away the finished fray score | The score is stored first | Fixed |
| 39 | Medium | A page kept showing an error after the server was back; the table view named the wrong period; a failed attack command was announced as finished | Corrected in the interface | Fixed |
| 40 | Medium | With several Zeek workers, beaconing and DNS tunnels can be missed. A reviewer rated this high for a larger sensor | Our sensor has one worker, so no result here is affected. Written in the limits of the report | Open |
| 41 | Medium | If the clock of Security Onion jumps back by more than two minutes, reading stops until the time is reached again | Not changed. The cloth shows a hole meanwhile | Open |
| 42 | Medium | A narrower suggestion can be wider than a request that already names one target, and the list of places that lose their proof ignores the direction | Not changed. A request for all addresses, as in the demo, is correct | Open |
| 43 | Low | A record with broken characters or an endless time would stop the reading of one sensor. No sensor is known to write one | Not changed | Open |
| 44 | Low | Two previews made before either is saved do not know of each other, and a second suppression of the same rule counts the first one's effect again | Not changed | Open |
| 45 | High | In the replay, step 5 moved the keyboard focus away from *Next*, and step 6 did not show the score it talked about | The focus stays, and the page scrolls to the score (browser test) | Fixed |
| 46 | Medium | The bar of the replay hid the end of a long thread | More room below | Fixed |
| 47 | Medium | After choosing a link under "Weakest places" with the keyboard, the focus is lost. At 200 % zoom the bar of the replay hides much of the page | Not changed | Open |
| 48 | Low | Escape does not close a thread on the Threads page; the search does not announce an empty result | Not changed | Open |

### Last look before the talk

Six more AI review agents read the finished project (code, guard, silent failures, specification, report, team notes).

| No. | Severity | Finding | What we did | State |
|---|---|---|---|---|
| 49 | High | A second Naseej on the same port overwrote the number of the first one and marked its jobs as failed | It refuses to start (test) | Fixed |
| 50 | High | A browser tab left open from the replay showed the recorded moment as live data | The page returns to the present when the replay ends | Fixed |
| 51 | High | After a rule change, an active suppression stayed "not tested" for ever, even with a fresh copy of the rules | The retest runs by itself once the copy is fresh (test) | Fixed |
| 52 | Medium | If testing a draft rule failed, a variation that nobody caught was not recorded as a gap | The gap is stored together with the score (test) | Fixed |
| 53 | Medium | A preview blamed a new suppression for what an active one already removed | It compares with today's active suppressions (test) | Fixed |
| 54 | Medium | `naseej doctor` accepts a sensor whose last record is up to an hour old | The demo script says to look at the sensors in Lab | Open |
| 55 | Medium | *Prove it* says "would miss" when Security Onion is only too slow to answer | The demo script says to repeat the test first | Open |
| 56 | Medium | The browser tests use the replay, so the forms for tests and suppressions are not tested by keyboard | Not changed | Open |
| 57 | Medium | The range guard accepts a network share on an outside name (`//name/share`). The lab network has no way out | Not changed | Open |

Not reviewed: the live state of the machines, known weaknesses in the installed packages, and Suricata, Zeek and dpkt themselves.
