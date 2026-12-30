# shellcheck shell=bash
# Generate a throwaway node and keys without inspecting the host network.
awg_fixture() {
    NODE_BIN="$TMPD/veiltrium-node"
    (cd node && CGO_ENABLED=0 go build -mod=readonly -o "$NODE_BIN" .)
    [[ "$("$NODE_BIN" version)" == "$AWG_VERSION" ]]
    NODE_TOOL="$NODE_BIN"
    jq -n --arg sk "$(openssl rand -base64 32)" --arg hk "$(openssl rand -base64 32)" \
        --arg pk "$(openssl rand -base64 32)" --arg psk "$(openssl rand -base64 32)" '
        {version:1, network:{port:4500, mtu:1350, ipv4:"10.44.55.0/24", ipv6:"fd50::/64", uplink:"eth0"},
         enabled:true, private:$sk, header:$hk, clients:{main:{slot:2, private:$pk, psk:$psk}}}' > "$AWG_STATE"
}

# Many disjoint allocations exercise both address families without a network call.
routing_fixture() {
    jq -nc --arg date "$(date -u +%F)" '
        {date:$date, domains:["ru","xn--p1ai","xn--80adxhks"],
         direct:([range(8192) | "\(40+(. / 2048 | floor)).\((. / 8 | floor)%256).\((.%8)*32).0/20"] +
                 [range(1;601) | "2a00:\(.)0::/30"])}' > "$1"
}
