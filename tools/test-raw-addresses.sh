#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "usage: $0 /path/to/tnl-core" >&2
    exit 2
fi
binary=$(realpath "$1")
if [[ ${TNL_RAW_TEST_ISOLATED:-} != 1 ]]; then
    exec unshare --net -- env TNL_RAW_TEST_ISOLATED=1 "$0" "$binary"
fi

work=$(mktemp -d)
cores=()
captures=()
unshare -n sleep infinity &
client=$!
unshare -n sleep infinity &
server=$!
stop() {
    local pid
    for pid in "${cores[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
    for pid in "${captures[@]}"; do kill -INT "$pid" 2>/dev/null || true; done
    for pid in "${cores[@]}" "${captures[@]}"; do wait "$pid" 2>/dev/null || true; done
    cores=()
    captures=()
}
cleanup() {
    stop
    kill "$client" "$server" 2>/dev/null || true
    wait "$client" "$server" 2>/dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
for pid in "$client" "$server"; do
    for _ in {1..100}; do
        [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
        sleep .02
    done
done
ip link add cli type veth peer name srv
ip link set cli netns "$client"
ip link set srv netns "$server"
for pid in "$client" "$server"; do
    end=cli; suffix=2
    if [[ $pid == "$server" ]]; then end=srv; suffix=1; fi
    nsenter -t "$pid" -n ip link set lo up
    nsenter -t "$pid" -n ip link set "$end" up
    for ip in "$suffix" "1$suffix"; do nsenter -t "$pid" -n ip addr add "198.18.42.$ip/24" dev "$end"; done
done

check() {
    local up=$1 down=$2 upnum=$3 downnum=$4 end pid role remote localip extra inner downlocal downpeer cap good wrong
    for end in srv cli; do
        if [[ $end == srv ]]; then
            pid=$server; role=server; localip=1; remote=2; inner=1
            extra='"listen":"198.18.42.1"'
        else
            pid=$client; role=client; localip=2; remote=1; inner=2
            extra='"bind_ip":"198.18.42.2"'
        fi
        downlocal=1$localip; downpeer=1$remote
        if [[ $up == bare || $down == bare ]]; then extra+=',"raw_proto":253'; fi
        cat > "$work/$end.json" <<JSON
{"role":"$role","transport":"raw","tun_name":"core1","tun_addr":"10.33.0.$inner/30","mtu":1280,
"crypto":{"enabled":true,"cipher":"aes-256-gcm","psk":"directional-address-regression"},
"raw_profile":"$up","raw_profile_down":"$down","peer":"198.18.42.$remote",
"raw_down_local":"198.18.42.$downlocal","raw_down_peer":"198.18.42.$downpeer",$extra}
JSON
        nsenter -t "$pid" -n tcpdump --immediate-mode -p -U -Q in -nn -i "$end" -w "$work/$end.pcap" ip 2>"$work/$end.dump" &
        captures+=("$!")
        for _ in {1..100}; do
            grep -q 'listening on' "$work/$end.dump" && break
            sleep .02
        done
        grep -q 'listening on' "$work/$end.dump"
        nsenter -t "$pid" -n "$binary" -config "$work/$end.json" >"$work/$end.log" 2>&1 &
        cores+=("$!")
    done
    local ready=0
    for _ in {1..12}; do
        if nsenter -t "$client" -n ping -q -c 1 -W 1 10.33.0.1 >/dev/null 2>&1; then ready=1; break; fi
        sleep .2
    done
    if [[ $ready != 1 ]]; then cat "$work/"*.log >&2; return 1; fi
    nsenter -t "$server" -n ping -q -c 3 -i .1 -s 820 -W 1 10.33.0.2 >/dev/null
    for pid in "$client" "$server"; do
        [[ $(nsenter -t "$pid" -n ip -o link show type tun | wc -l) == 1 ]]
    done
    sleep .15
    stop
    for end in srv cli; do
        if [[ $end == srv ]]; then good="src 198.18.42.2 and dst 198.18.42.1"; cap="ip proto $upnum"
        else good="src 198.18.42.11 and dst 198.18.42.12"; cap="ip proto $downnum"; fi
        if [[ $cap == 'ip proto 1' ]]; then cap='icmp and (icmp[0] = 8 or icmp[0] = 0)'; fi
        [[ $(tcpdump -nr "$work/$end.pcap" "($cap) and $good" 2>/dev/null | wc -l) -ge 3 ]]
        wrong=$(tcpdump -nr "$work/$end.pcap" "($cap) and not ($good)" 2>/dev/null | wc -l)
        [[ $wrong == 0 ]]
    done
    echo "$up/$down OK"
}

check ah esp 51 50
check esp ah 50 51
check gre tcp 47 6
check tcp tcp 6 6
check udp sctp 17 132
check bare icmp 253 1
check ipip l2tpv3 4 115
check etherip ipcomp 97 108
