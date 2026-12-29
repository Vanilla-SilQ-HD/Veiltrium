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
