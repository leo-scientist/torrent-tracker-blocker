#!/bin/sh
# Capture BitTorrent traffic and some protocols that must not be mistaken for it, and extract the
# payload fixtures in tests/data from the captures. See tests/data/README.md for what is captured
# and what was learned from it.
#
# Everything runs in throwaway containers on an internal docker network (no route to the
# internet, no DNS for public names): tracker, seeder, leechers and DHT nodes only ever talk to
# each other. Only building the image reaches the internet, to install packages.
#
# Usage: scripts/capture-fixtures.sh [WORK_DIR]
# WORK_DIR (default: a new temporary directory) keeps the captures and client configuration.
set -eu

cd "$(dirname "$0")/.."
repo=$PWD
work=${1:-$(mktemp -d)}
mkdir -p "$work"
work=$(cd "$work" && pwd)
image=tracker-blocker-capture
network=tracker-blocker-capture
subnet=10.77.0
# Documentation prefix: never routed anywhere.
subnet6=2001:db8:77::
tracker=$subnet.2
qbittorrent=$subnet.10
transmission=$subnet.11
aria2=$subnet.12
server=$subnet.20
client=$subnet.21
duration=${CAPTURE_SECONDS:-45}
sni=tracker.example.org
containers="tracker qbittorrent transmission aria2 server client"

echo "=== Building $image (installs packages from the internet)"
docker build -q -t "$image" - >/dev/null <<'EOF'
FROM debian:trixie-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    qbittorrent-nox transmission-daemon transmission-cli aria2 mktorrent tcpdump ethtool python3 \
    chromium curl openssl openssh-client openssh-server wireguard-tools iproute2 bind9-dnsutils \
    shadowsocks-libev coturn iputils-ping ca-certificates procps >/dev/null && rm -rf /var/lib/apt/lists/*
EOF

cleanup() {
    for name in $containers; do
        docker rm -f "capture-$name" "capture-$name-tcpdump" >/dev/null 2>&1 || true
    done
}

trap 'cleanup; docker network rm "$network" >/dev/null 2>&1 || true' EXIT
cleanup
docker network rm "$network" >/dev/null 2>&1 || true
docker network create --internal --ipv6 --subnet "$subnet.0/24" --subnet "$subnet6/64" "$network" >/dev/null

# host NAME ADDRESS FILE: start an idle container on the capture network, with the work dir at /work,
# and record everything it sends and receives into $work/FILE.pcap before anything runs in it.
# Offloads are switched off, so that packets are recorded as they would be on a real wire.
host() {
    docker run -d --name "capture-$1" --hostname "$1" --network "$network" --ip "$2" --ip6 "$subnet6${2##*.}" \
        --cap-add NET_ADMIN -v "$work:/work" -v "$repo/scripts:/scripts:ro" -w /work "$image" sleep infinity >/dev/null
    docker run -d --name "capture-$1-tcpdump" --network "container:capture-$1" --cap-add NET_ADMIN \
        --cap-add NET_RAW -v "$work:/work" "$image" sh -c \
        "ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1; exec tcpdump -i eth0 -U -s 0 -w /work/$3.pcap" \
        >/dev/null
    sleep 1
}

# start NAME COMMAND...: run a command in the background in container NAME.
start() {
    name=$1
    shift
    docker exec -d "capture-$name" "$@"
}

prepare_torrent() {
    docker run --rm -v "$work:/work" -w /work "$image" sh -euc "
        rm -rf seed torrent && mkdir -p seed torrent
        head -c 8388608 /dev/urandom >seed/payload.bin
        mktorrent -l 16 -a http://$tracker:6969/announce -a udp://$tracker:6969/announce \
            -o torrent/payload.torrent seed/payload.bin >/dev/null
    "
}

# qbittorrent_config ENCRYPTION PROTOCOL: 0 prefer, 1 require, 2 disable; TCP, UTP or Both.
qbittorrent_config() {
    mkdir -p "$work/qbittorrent/qBittorrent/config"
    cat >"$work/qbittorrent/qBittorrent/config/qBittorrent.conf" <<EOF
[LegalNotice]
Accepted=true

[BitTorrent]
Session\\Port=6881
Session\\Encryption=$1
Session\\BTProtocol=$2
Session\\DHTEnabled=true
Session\\DHTBootstrapNodes=$transmission:51413, $aria2:6883
Session\\LSDEnabled=false
Session\\PeXEnabled=true
Session\\AnnounceToAllTiers=true
Session\\QueueingSystemEnabled=false
Session\\SSRFMitigation=false

[Network]
PortForwardingEnabled=false
EOF
}

# transmission_config ENCRYPTION TCP: 0 prefer plaintext, 1 prefer encryption, 2 require; true/false.
transmission_config() {
    mkdir -p "$work/transmission"
    rm -f "$work/transmission/resume/"* "$work/transmission/torrents/"* 2>/dev/null || true
    cat >"$work/transmission/settings.json" <<EOF
{
    "encryption": $1,
    "tcp-enabled": $2,
    "utp-enabled": true,
    "dht-enabled": true,
    "lpd-enabled": false,
    "pex-enabled": true,
    "peer-port": 51413,
    "peer-port-random-on-start": false,
    "port-forwarding-enabled": false,
    "rpc-enabled": true,
    "rpc-whitelist-enabled": false,
    "rpc-authentication-required": false,
    "download-dir": "/work/download",
    "ratio-limit-enabled": false
}
EOF
    printf "%s 6881\n" "$qbittorrent" "$subnet6${qbittorrent##*.}" >"$work/transmission/dht.bootstrap"
}

start_qbittorrent() {
    # shellcheck disable=SC2086 # an empty option is left out on purpose
    start qbittorrent qbittorrent-nox --profile=/work/qbittorrent --confirm-legal-notice $qbittorrent_check \
        --save-path="$qbittorrent_path" /work/torrent/payload.torrent
}

start_transmission() {
    start transmission sh -c "transmission-daemon -g /work/transmission && sleep 2 &&
        transmission-remote -a /work/torrent/payload.torrent -w $transmission_path"
}

# swarm NAME SEEDER QB_ENCRYPTION QB_PROTOCOL TR_ENCRYPTION TR_TCP [ARIA2_OPTIONS]: SEEDER
# (qbittorrent or transmission) starts first with the data; the other client, and aria2 unless its
# options are "-", download it. Every node is captured.
swarm() {
    scenario=$1 seeder=$2
    echo "=== Swarm: $scenario"
    qbittorrent_config "$3" "$4"
    transmission_config "$5" "$6"
    rm -rf "$work/qbittorrent/qBittorrent/data" "$work/download"
    mkdir -p "$work/download"
    qbittorrent_path=/work/download transmission_path=/work/download qbittorrent_check=
    eval "${seeder}_path=/work/seed"

    # Without the check qBittorrent takes the data for complete; it only has it when it seeds.
    if [ "$seeder" = qbittorrent ]; then qbittorrent_check=--skip-hash-check; fi

    host tracker "$tracker" "$scenario-tracker"
    start tracker python3 /scripts/capture_tracker.py "$tracker" 6969
    host qbittorrent "$qbittorrent" "$scenario-qbittorrent"
    # libtorrent runs its DHT only on addresses with a default route. The gateways do not exist, so
    # nothing can leave the network through them.
    docker exec capture-qbittorrent sh -c \
        "ip route add default via $subnet.254 && ip -6 route add default via ${subnet6}fe"
    host transmission "$transmission" "$scenario-transmission"
    "start_$seeder"
    sleep 5

    if [ "$seeder" = qbittorrent ]; then start_transmission; else start_qbittorrent; fi

    if [ "${7:-}" != "-" ]; then
        host aria2 "$aria2" "$scenario-aria2"
        # shellcheck disable=SC2086 # the options are split on purpose
        start aria2 aria2c --dir=/work/download/aria2 --listen-port=6883 --enable-dht=true --dht-listen-port=6883 \
            --dht-entry-point="$qbittorrent:6881" --bt-enable-lpd=false --seed-ratio=0.0 ${7:-} \
            /work/torrent/payload.torrent
    fi

    sleep "$duration"
    cleanup
}

# Protocols that must not be taken for BitTorrent, each sent from "client" to "server".
negatives() {
    echo "=== Other protocols"
    rm -rf "$work/negatives" && mkdir -p "$work/negatives"
    host server "$server" negatives-server
    host client "$client" negatives-client
    docker exec capture-server sh -euc "
        cd /work/negatives
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$sni -days 1 \
            -keyout tls.key -out tls.crt 2>/dev/null
        openssl s_server -quiet -www -accept 443 -key tls.key -cert tls.crt </dev/null >/dev/null 2>&1 &
        openssl s_server -quiet -www -accept 8443 -key tls.key -cert tls.crt </dev/null >/dev/null 2>&1 &
        ssh-keygen -A >/dev/null && mkdir -p /run/sshd && /usr/sbin/sshd
        turnserver -n --listening-ip=$server --no-tls --no-dtls --no-cli >/dev/null 2>&1 &
        ss-server -s $server -p 8388 -k capture -m chacha20-ietf-poly1305 >/dev/null 2>&1 &
        python3 -m http.server -b $server 8080 >/dev/null 2>&1 &
        umask 077
        wg genkey >server.key && wg pubkey <server.key >server.pub
        wg genkey >client.key && wg pubkey <client.key >client.pub
        ip link add wg0 type wireguard
        wg set wg0 listen-port 51820 private-key server.key peer \$(cat client.pub) allowed-ips 10.99.0.2/32
        ip address add 10.99.0.1/24 dev wg0 && ip link set wg0 up
    "
    sleep 2
    docker exec capture-client sh -uc "
        cd /work/negatives
        resolve='--resolve $sni:443:$server'
        # OpenSSL 3.5 sends an X25519MLKEM768 key share, which makes the ClientHello span two segments.
        curl -sk \$resolve https://$sni/ -o /dev/null
        curl -sk -m 3 --http3-only \$resolve https://$sni/ -o /dev/null
        # Chromium shuffles its TLS extensions, so the server name lands in different places.
        for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
            timeout 20 chromium --headless --no-sandbox --disable-gpu --disable-background-networking \
                --ignore-certificate-errors --host-resolver-rules='MAP $sni $server' --user-data-dir=/tmp/chromium \
                --dump-dom https://$sni:8443/ >/dev/null 2>&1
        done
        ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 $server true 2>/dev/null
        turnutils_stunclient $server >/dev/null
        dig +tries=1 +time=1 @$server $sni >/dev/null
        ss-local -s $server -p 8388 -l 1080 -b 127.0.0.1 -k capture -m chacha20-ietf-poly1305 >/dev/null 2>&1 &
        sleep 1
        curl -s -m 3 --socks5-hostname 127.0.0.1:1080 http://$server:8080/ -o /dev/null
        ip link add wg0 type wireguard
        wg set wg0 private-key client.key peer \$(cat server.pub) endpoint $server:51820 allowed-ips 10.99.0.0/24
        ip address add 10.99.0.2/24 dev wg0 && ip link set wg0 up
        ping -c 1 -W 2 10.99.0.1 >/dev/null
    "
    sleep 1
    cleanup
}

prepare_torrent
swarm mse-tcp transmission 1 TCP 2 true "--bt-require-crypto=true --bt-min-crypto-level=arc4"
swarm utp transmission 1 UTP 2 false -
swarm plain qbittorrent 2 TCP 0 true
negatives

echo "=== Extracting fixtures into tests/data"
docker run --rm -v "$work:/work:ro" -v "$repo/scripts:/scripts:ro" -v "$repo/tests/data:/data" "$image" \
    python3 /scripts/extract_fixtures.py /work /data
echo "Captures are in $work"
