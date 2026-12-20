#!/usr/bin/env bash
# Use a disposable Linux runner. Keep the resolver and both ends of the link private.
set -euo pipefail
if [[ $(uname -s) != Linux || $(id -u) == 0 || $# -lt 1 || $# -gt 2 || ! -x $1
      || ( $# == 2 && $2 != --browser ) ]]; then
    echo "Expected a native server executable and a non-root Linux runner" >&2
    exit 2
fi

if [[ ${2:-} == --browser ]]; then
    for tool in google-chrome certutil pk12util; do
        command -v "$tool" >/dev/null
    done
fi

for family in 4 6; do
    sudo unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
        -- /bin/bash -euc '
        [[ $(readlink /proc/self/ns/net) != "$1" && $(readlink /proc/self/ns/mnt) != "$2" ]]
        [[ $(ip -o link show | wc -l) == 1 && $(readlink -f /var/run) == /run ]]
        case "$3" in
            4) peer=192.0.2.1; client=192.0.2.2; bits=30; other=6; flags=() ;;
            6) peer=2001:db8::1; client=2001:db8::2; bits=64; other=4; flags=(nodad) ;;
            *) exit 2 ;;
        esac

        # Hide host resolver sockets, netns handles and systemd-resolved files.
        mount -t tmpfs -o size=16m,nodev,nosuid,noexec,mode=755 tmpfs /run
        printf "nameserver %s\noptions attempts:1 timeout:2\n" "$peer" > /run/lab-dns
        target=$(readlink -m /etc/resolv.conf)
        if [[ $target == /run/* ]]; then
            mkdir -p "$(dirname "$target")"
            cp /run/lab-dns "$target"
        else
            mount --bind /run/lab-dns /etc/resolv.conf
        fi
        sed "s/^hosts:.*/hosts: dns/" /etc/nsswitch.conf > /run/lab-nss
        mount --bind /run/lab-nss /etc/nsswitch.conf
        install -d -m 700 -o "$4" -g "$5" /run/radix-lab

        ip netns add radix-peer
        ip link add client0 type veth peer name peer0 netns radix-peer
        for dev in client0 peer0; do
            ns=()
            address=$client
            if [[ $dev == peer0 ]]; then
                ns=(ip netns exec radix-peer)
                address=$peer
            fi
            "${ns[@]}" ip link set lo up
            "${ns[@]}" ip -"$other" address flush dev lo scope host
            if [[ $other == 6 ]]; then
                "${ns[@]}" ip link set "$dev" addrgenmode none
            fi
            "${ns[@]}" ip link set "$dev" up
            "${ns[@]}" ip -"$3" address add "$address/$bits" dev "$dev" "${flags[@]}"
            [[ -z $("${ns[@]}" ip -"$other" -o address show) ]]
            [[ -z $("${ns[@]}" ip -"$3" route show default) ]]
        done
        if [[ $7 == --browser ]]; then
            # Only the private mount namespace sees the synthetic Chrome policy.
            mount -t tmpfs -o size=1m,nodev,nosuid,noexec,mode=755 tmpfs /etc/opt
            policy=/etc/opt/chrome/policies/managed
            mkdir -p "$policy"
            printf "%s\n" "$8" > "$policy/radix.json"
            script=tests/browser_mtls.py
        else
            # Permit the DNS fixture to bind UDP and TCP 53 only in the peer namespace.
            ip netns exec radix-peer sysctl -qw net.ipv4.ip_unprivileged_port_start=53
            script=tests/resolver.py
        fi
        run=(setpriv --reuid="$4" --regid="$5" --clear-groups --no-new-privs
             env -i PATH=/usr/bin:/bin /usr/bin/python3 "$script" "$6" "$3")
        ip netns exec radix-peer "${run[@]}" peer &
        pid=$!
        "${run[@]}" client
        wait "$pid"
    ' resolver "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" \
        "$family" "$(id -u)" "$(id -g)" "$1" "${2:-}" \
        '{"AutoSelectCertificateForUrls": ["{\"pattern\":\"https://radix.test:19443\",\"filter\":{\"ISSUER\":{\"CN\":\"Radix Operator CA\"},\"SUBJECT\":{\"CN\":\"operator\"}}}"]}'
done
