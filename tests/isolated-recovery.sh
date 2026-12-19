#!/usr/bin/env bash
# A07. Use only a disposable Linux runner. Each family gets two fresh links.
set -euo pipefail
if [[ $(uname -s) != Linux || $(id -u) == 0 || $# != 1 || ! -x $1 ]]; then
    echo "Expected a native server executable and a non-root Linux runner" >&2
    exit 2
fi

for family in 4 6; do
    sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout --kill-after=5 180 \
        unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
        -- /bin/bash -euo pipefail -c '
        [[ $(readlink /proc/self/ns/net) != "$1" && $(readlink /proc/self/ns/mnt) != "$2" ]]
        [[ $$ == 1 && $4 != 0 && $(ip -o link show | wc -l) == 1 ]]
        [[ $(readlink -f /var/run) == /run ]]
        family=$3
        case "$family" in
            4) enroll=192.0.2. admin=198.51.100. bits=30 other=6 flags=() ;;
            6) enroll=2001:db8:1:: admin=2001:db8:2:: bits=64 other=4 flags=(nodad) ;;
            *) exit 2 ;;
        esac

        mount -t tmpfs -o size=64m,nodev,nosuid,mode=755 tmpfs /run
        install -d -m 700 -o "$4" -g "$5" /run/radix-lab
        ip netns add enroll
        ip netns add admin
        ip link add enroll0 type veth peer name en0 netns enroll
        ip link add admin0 type veth peer name op0 netns admin

        link_up() {
            if [[ $family == 4 ]]; then
                "${ns[@]}" ip link set "$1" addrgenmode none
            fi
            "${ns[@]}" ip link set "$1" up
            "${ns[@]}" ip -"$family" address add "$2/$bits" dev "$1" "${flags[@]}"
        }
        for role in server enroll admin; do
            ns=()
            if [[ $role != server ]]; then
                ns=(nsenter --net="/run/netns/$role" --)
            fi
            "${ns[@]}" sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
            "${ns[@]}" ip link set lo up
            "${ns[@]}" ip -"$other" address flush dev lo scope host
            case "$role" in
                server) link_up enroll0 "${enroll}1"; link_up admin0 "${admin}1" ;;
                enroll) link_up en0 "${enroll}2" ;;
                admin) link_up op0 "${admin}2" ;;
            esac
            unused=$("${ns[@]}" ip -"$other" -o address show)
            defaults=$("${ns[@]}" ip -"$family" route show default)
            [[ -z $unused && -z $defaults ]]
        done

        # Only unprivileged processes access the checkout and lab files.
        user=(setpriv --reuid="$4" --regid="$5" --clear-groups --no-new-privs
              env -i PATH="$PATH")
        run=("${user[@]}" /usr/bin/python3 tests/separate_recovery.py "$6" "$family")
        children=()
        "${run[@]}" server </dev/null &
        children+=("$!")
        for role in enroll admin; do
            nsenter --net="/run/netns/$role" -- "${run[@]}" "$role" </dev/null &
            children+=("$!")
        done

        # PID 1 exiting tears down all workers on error or timeout. Never
        # derive privileged commands or their arguments from marker contents.
        await_marker() {
            local pid
            until "${user[@]}" test -f "/run/radix-lab/$1"; do
                for pid in "${children[@]}"; do
                    if ! kill -0 "$pid" 2>/dev/null; then
                        echo "IPv$family worker exited while awaiting $1" >&2
                        exit 1
                    fi
                done
                sleep 0.05
            done
        }
        await_marker drop
        ip -n enroll link set en0 down
        "${user[@]}" touch /run/radix-lab/down
        await_marker restore
        ip -n enroll link set en0 up
        # Linux can delete IPv6 addresses when the interface goes down.
        if [[ $family == 6 ]]; then
            ip -n enroll -6 address replace "${enroll}2/$bits" dev en0 nodad
        fi
        "${user[@]}" touch /run/radix-lab/up
        for pid in "${children[@]}"; do
            wait "$pid"
        done
    ' recovery "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" \
        "$family" "$(id -u)" "$(id -g)" "$1"
done
