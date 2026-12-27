#!/bin/bash
# Plug the VMware adapters into the Docker networks
join() {
  nmcli device set "$1" managed no
  ip addr flush dev "$1"
  ip link set "$1" master "$2"
  ip link set "$1" up promisc on
}
join eth1 br-dmz
join eth2 br-internal
bridge link
