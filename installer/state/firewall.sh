# The firewall backup follows the last confirmed protocol state. A later failure can then
# restore it without undoing a different protocol whose change already succeeded.
firewall_checkpoint() {
    (( FW_TXN == 1 )) || return 0
    cp -p /etc/nftables.conf "${TXN_DIR}/firewall/f1" || die "could not save the confirmed firewall state."
    sync
}
firewall_restore_reality() {
    (( FW_TXN == 1 )) || return 0
    REALITY_PORT="${FW_OLD_REALITY_PORT}"
    REALITY_ENABLE="${FW_OLD_REALITY_ENABLE}"
    apply_firewall "${REALITY_ENABLE}"
    firewall_checkpoint
}
firewall_restore_trusttunnel() {
    (( FW_TXN == 1 )) || return 0
    TT_PORT="${FW_OLD_TT_PORT}"
    TT_ENABLE="${FW_OLD_TT_ENABLE}"
    apply_firewall "${REALITY_ENABLE}"
    firewall_checkpoint
}
firewall_finish() {
    (( FW_TXN == 1 )) || return 0
    txn_commit firewall
    FW_TXN=0
}
