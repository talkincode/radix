#!/usr/bin/env bash
# Use a disposable Linux CI runner. No service or test runs as root.
set -euo pipefail
if [[ $(uname -s) != Linux || $(id -u) == 0 || $# != 1 || ! -x $1 ]]; then
    echo "Expected a native server executable and a non-root Linux runner" >&2
    exit 2
fi

for family in 4 6; do
    # The privileged shell only configures the new namespace. Drop privileges
    # and clear the environment before executing any code from the checkout.
    sudo unshare --net -- /bin/bash -euc '
        [[ $(readlink /proc/self/ns/net) != "$1" ]]
        [[ $(ip -o link show | wc -l) == 1 ]]
        ip link set dev lo up
        case "$2" in
            4) ip -6 address flush dev lo scope host ;;
            6) ip -4 address flush dev lo scope host ;;
            *) exit 2 ;;
        esac
        exec setpriv --reuid="$3" --regid="$4" --clear-groups --no-new-privs \
            env -i PATH=/usr/bin:/bin /usr/bin/python3 tests/single_stack.py "$5" \
            --family "$2" --require-hybrid
    ' single-stack "$(readlink /proc/self/ns/net)" "$family" "$(id -u)" "$(id -g)" "$1"
done
