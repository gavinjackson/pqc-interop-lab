# Baked lab WireGuard / Rosenpass keysets
#
# These are throwaway keys generated once with rosenpass 0.2.3 (`rp genkey`
# + `rp pubkey`) and baked into the vpn-client and wireguard images at build
# time. They exist because the lab network is `internal: true`, so nothing
# can be fetched at container start, and because the rosenpass exchange must
# be deterministic for the matrix cases.
#
# They protect nothing: the lab network has no egress and these keys are
# never used anywhere else. Do NOT reuse them for anything real.
#
# Layout (as produced by rp):
#   client/sk/{pqsk,pqpk,wgsk}        client secret dir
#   client/peers/server/{pqpk,wgpk}   the wireguard server's public keys
#   server/sk/{pqsk,pqpk,wgsk}        server secret dir
#   server/peers/client/{pqpk,wgpk}   the vpn client's public keys
