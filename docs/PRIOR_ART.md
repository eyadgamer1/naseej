# Prior work

None of the single ideas in Naseej is new. This page lists what we found, read on 26 December 2026, and what is different here.

## Sources named in the brief

| Source | What it does | What Naseej takes from it or does differently |
|---|---|---|
| [Detection Validation and Decay: Stop Silent Failures](https://socprime.com/blog/detection-validation-and-decay/), Brandi Moore, SOC Prime, 24 September 2026 | Argues that an enabled rule is not a proven rule. Describes a ladder of evidence and four signals of decay, among them canary events and periodic replay | The same starting point. The article is advice and promotes a product; Naseej runs the loop and draws the result |
| [US 12730884 B2](https://patents.google.com/patent/US12730884B2/en), Expel Inc., granted 8 September 2026 | Builds a suppression rule from past benign alerts, simulates it on past alerts and deploys it only when the numbers pass a threshold. We read the first part of the document and a summary of the rest | Our regret preview answers a similar question, but replays packets of known attacks through the engine, shows both sides to a person, and never deploys. This is a student project; anyone who wants to sell something similar should read the patent |
| [The Exclusion Ratchet](https://arxiv.org/abs/2608.31062), Dhananjeyan and Kumaran U, 31 August 2026 | Measures 8,234 revisions of the SigmaHQ rules: 1,642 exclusions added, 304 withdrawn | The reason that every suppression here has an owner, a reason and an end date, and is retested when rules change |
| [From Intention to Practice: Towards Systematic Validation of NIDS Rule Enforcement](https://www.usenix.org/conference/nsdi26/presentation/liu-huan) (NIDSFuzz), Liu and others, NSDI 2026 | A fuzzer that mutates traffic from the deployed rules and reports over 10,000 enforcement problems. We read the abstract page, not the paper | Our fray test is far smaller: at most 12 fixed, explainable variations of one real alert. It finds gaps in coverage, not bugs in the engine |
| [Dalton](https://github.com/secureworks/dalton) and [Flowsynth](https://github.com/secureworks/flowsynth), Secureworks | Dalton runs captures against Suricata, Snort or Zeek with chosen rules; Flowsynth compiles a text description into a capture | Our shadow engine does the same job as one small part of Dalton, tied to one alert and checked for parity with the live sensor |
| [Weaving a Carpet from Log Entries](https://uclab.fh-potsdam.de/publications/weaving-a-carpet-from-log-entries-a-network), Landstorfer and others, VAST 2014 | Draws each log record as a row of pixels; the picture resembles a carpet | The closest visual ancestor. Its rows show log content. Our weave shows whether a quiet place can be trusted |

## Found in our own search

Five searches on 26 December 2026, for continuous detection testing on Security Onion, silent sensors, capture variations and
purple team loops.

| Project | How close it comes |
|---|---|
| [`so-test`](https://docs.securityonion.net/en/3/main/so-test/) and [so-tcpreplay](https://docs.securityonion.net/en/3/main/pcaps/) in Security Onion | Replays sample captures into the sensor. A person starts it and a person looks for the alerts |
| [suricata-verify](https://docs.suricata.io/en/latest/devguide/codebase/testing.html) | Compares captures with expected alerts, to test Suricata itself |
| [PILA Suite](https://dev.to/bryant_h_3b3b3b/automating-purple-team-lifecycle-how-i-built-pila-suite-1k2f) | The closest project we found: one person's loop that emulates attacks, asks Elasticsearch for alerts, helps write a detection and tests again. It uses Suricata; its author calls the Zeek part unfinished. We found no expiry of proof, no effect of suppressions or sensor gaps, and no Security Onion |
| [Silent sensor detection](https://limacharlie.io/blog/detect-silent-sensors-edr-telemetry-gaps-with-limacharlie) by LimaCharlie, [SIEM Readiness](https://www.elastic.co/blog/siem-readiness) by Elastic | Notice missing data. They do not test whether an attack would be detected |
| VECTR, Caldera, Atomic Red Team | Plan, run or record attack tests. They do not turn the result into the state of a live view |

## Our claim

We found no open project that joins these into one live loop on Security Onion, where silence itself carries evidence: a test
that arrives proves a place, and age, a rule change, a silent sensor, a suppression or an escaped variation takes that proof
away again.

The limit of this claim is the search behind it: six named sources and five web searches, in English, on one day.
