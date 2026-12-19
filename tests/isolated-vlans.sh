#!/usr/bin/env bash
# A09–A11. Run only on a disposable Linux runner. No host ports participate.
set -euo pipefail
if [[ $(uname -s) != Linux || $(id -u) == 0 || $# != 1 || ! -x $1 ]]; then
    echo "Expected a native server executable and a non-root Linux runner" >&2
    exit 2
fi

# The PID namespace tears down every lab process even if one test fails.
# All network handles and temporary credentials live in the private /run.
sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout --kill-after=5 180 \
    unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    -- /bin/bash -euo pipefail -c '
    [[ $(readlink /proc/self/ns/net) != "$1" && $(readlink /proc/self/ns/mnt) != "$2" ]]
    [[ $$ == 1 && $3 != 0 && $(ip -o link show | wc -l) == 1 ]]
    [[ $(readlink -f /var/run) == /run ]]
    mount -t tmpfs -o size=64m,nodev,nosuid,mode=755 tmpfs /run
    install -d -m 700 -o "$3" -g "$4" /run/radix-lab
    ip link set lo up
    ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 mcast_snooping 0
    ip link set br0 addrgenmode none
    ip link set br0 up

    # Endpoints start with no VLAN. Only the resource ports have a PVID.
    declare -A port=([A]=a0 [B]=b0 [R10]=r10 [R20]=r20)
    declare -A host=([A]=11 [B]=12 [R10]=110 [R20]=120)
    declare -A mac
    for role in A B R10 R20; do
        dev=${port[$role]}
        suffix=${host[$role]}
        mac[$role]=$(printf "02:00:00:00:00:%02x" "$suffix")
        ip netns add "$role"
        ip link add "$dev" type veth peer name eth0 netns "$role"
        ip link set "$dev" addrgenmode none
        ip link set "$dev" master br0
        ip link set "$dev" up
        ip -n "$role" link set lo up
        ip -n "$role" link set eth0 address "${mac[$role]}"
        ip -n "$role" link set eth0 up
        ip -n "$role" -4 address add "192.0.2.$suffix/24" dev eth0
        ip -n "$role" -6 address add "2001:db8:1::$suffix/64" dev eth0 nodad
        [[ -z $(ip -n "$role" -4 route show default) && -z $(ip -n "$role" -6 route show default) ]]
    done
    bridge vlan add dev r10 vid 10 pvid untagged
    bridge vlan add dev r20 vid 20 pvid untagged
    [[ -z $(ip -4 route show default) && -z $(ip -6 route show default) ]]

    # Give both clients both destination MACs. Cross-VLAN requests must fail
    # at the bridge even when ARP and IPv6 neighbor discovery are unnecessary.
    neighbor() {
        ip -n "$1" -4 neigh add "192.0.2.${host[$2]}" lladdr "${mac[$2]}" dev eth0 nud permanent
        ip -n "$1" -6 neigh add "2001:db8:1::${host[$2]}" lladdr "${mac[$2]}" dev eth0 nud permanent
    }
    for endpoint in A B; do
        for resource in R10 R20; do
            neighbor "$endpoint" "$resource"
            neighbor "$resource" "$endpoint"
        done
    done

    # Drop privileges before loading any checkout code. The privileged shell
    # accepts only four ordered operations on the synthetic links.
    run=(setpriv --reuid="$3" --regid="$4" --clear-groups --no-new-privs
         env -i PATH="$PATH" /usr/bin/python3 tests/vlan_lab.py)
    children=()
    for role in R10 R20 A B; do
        nsenter --net="/run/netns/$role" -- "${run[@]}" "$role" "$5" </dev/null &
        children+=("$!")
    done
    # The NAS writes commands to a pipe. Only the shell can open the return
    # FIFO. Its read end becomes NAS stdin before dropping privileges.
    mkfifo -m 600 /run/bridge-replies
    # shellcheck disable=SC2094
    "${run[@]}" NAS "$5" </run/bridge-replies | {
        for step in admit-a-10 admit-b-20 rotate-a remove-a-10 finish; do
            IFS= read -r -n 64 -t 90 command
            [[ $command == "$step" ]] || { echo "Unexpected lab bridge step" >&2; exit 1; }
            case "$step" in
                admit-a-10) bridge vlan add dev a0 vid 10 pvid untagged ;;
                admit-b-20) bridge vlan add dev b0 vid 20 pvid untagged ;;
                rotate-a)
                    ip -n A -6 address add 2001:db8:1::21/64 dev eth0 nodad
                    ip -n A -6 address change 2001:db8:1::11/64 dev eth0 preferred_lft 0
                    ip -n A -6 -o address show dev eth0 deprecated | grep -F "2001:db8:1::11/64"
                    for resource in R10 R20; do
                        ip -n "$resource" -6 neigh add 2001:db8:1::21 lladdr "${mac[A]}" dev eth0 nud permanent
                    done
                    ;;
                remove-a-10) bridge vlan del dev a0 vid 10 ;;
                finish) break ;;
            esac
            echo ok >&3
        done
    } 3>/run/bridge-replies
    for child in "${children[@]}"; do
        wait "$child"
    done
    echo "Virtual dual-stack isolation and removal passed. Hardware results remain unknown."
' vlans "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" \
    "$(id -u)" "$(id -g)" "$1"
