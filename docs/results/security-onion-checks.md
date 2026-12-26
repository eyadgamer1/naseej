# Checks read from the Security Onion machine

Read on 26 December 2026 with read-only commands.

| Check | Where | Result |
|---|---|---|
| Errors during setup | `/root/errors.log` | empty file |
| Full configuration run after our changes | `/opt/so/log/salt/so-salt-minion-check` | `Succeeded: 1955 (changed=36)`, `Failed: 0` |
| Suricata rules imported | count of `engine: suricata` in the index `so-detection` | 68,843 |
| Why Elasticsearch got more memory | `/opt/so/log/soc/sensoroni-server.log` | `circuit_breaking_exception`: a request would need 605,286,720 bytes, the limit was 597,688,320 |
| Zeek processes that capture traffic | `/opt/so/conf/zeek/node.cfg` | one worker (`lb_procs=1`) |
| All parts running after a restart of the three machines | `so-status` | 15 of 15 containers running |
| Delay of Zeek's `SSH::Password_Guessing` | `notice` records in Security Onion, compared with the end of our runs `20261226-114753-ssh-guess-49c9` and `20261226-124343-ssh-guess-e3f9` | 1048 and 990 seconds |
