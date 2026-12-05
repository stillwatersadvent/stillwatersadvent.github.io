#!/bin/sh
# kamchatka: put this box on Leaf's Tailscale network (run as root, from /root)
cd /root
curl -O https://pkgs.tailscale.com/stable/tailscale_1.106.4_386.tgz
mkdir -p ts
tar xzf tailscale_1.106.4_386.tgz -C ts --strip-components=1
cp ts/tailscale ts/tailscaled /usr/local/bin/
mkdir -p /var/lib/tailscale /var/run/tailscale
nohup tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/var/run/tailscale/tailscaled.sock >/root/tsd.log 2>&1 &
sleep 3
tailscale --socket=/var/run/tailscale/tailscaled.sock up
