#!/bin/sh
# Runs on the lab machines at boot. Gives every container its own network card on the isolated segment, so that all
# traffic between containers really crosses the wire that Security Onion listens to.
# /etc/naseej/hosts holds: name address card-MAC role
set -eu
. /etc/naseej/env
exec >/var/log/naseej-start.log 2>&1
i=0
until docker info >/dev/null 2>&1; do i=$((i + 1)); [ "$i" -lt 60 ] || exit 1; sleep 1; done

# A stopped container gives its card back to this machine, so stop first, then start clean.
fresh() {
  if docker inspect "$1" >/dev/null 2>&1; then docker stop -t 2 "$1" >/dev/null; docker rm "$1" >/dev/null; sleep 0.5; fi
}

fresh naseej-tap
while read -r name ip mac role; do
  fresh "naseej-$name"
  docker run -d --name "naseej-$name" --init --network none --cap-add NET_ADMIN \
    -e LAB_PASSWORD -e LAB_WAIT_IP="$ip" naseej-lab:1 "$role" >/dev/null
  card=$(ip -o link | grep -i "$mac" | cut -d: -f2 | tr -d ' ')
  pid=$(docker inspect -f '{{.State.Pid}}' "naseej-$name")
  ip link set "$card" down
  ip link set "$card" name lab0
  ip link set lab0 netns "$pid"
  nsenter -t "$pid" -n ip addr add "$ip/24" dev lab0
  nsenter -t "$pid" -n ip link set lab0 up
done < /etc/naseej/hosts

if grep -q '^attacker ' /etc/naseej/hosts; then
  docker run -d --name naseej-tap --init --network container:naseej-attacker --cap-add NET_RAW --cap-add NET_ADMIN \
    naseej-lab:1 idle >/dev/null
fi
echo started
