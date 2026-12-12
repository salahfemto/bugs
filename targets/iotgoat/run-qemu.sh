#!/bin/sh
# Boot OWASP IoTGoat (x86) under QEMU for dynamic analysis.
#
# Networking: OpenWrt x86 brings the NIC up as LAN with static 192.168.1.1, so we
# put QEMU's user-net on the same subnet and forward host ports to that guest IP.
#
#   host:8080  -> guest 192.168.1.1:80    (LuCI web UI, needs login)
#   host:8443  -> guest 192.168.1.1:443
#   host:65534 -> guest 192.168.1.1:65534 (telnet BACKDOOR, no auth — F2)
#
# Serial console is redirected per the caller (e.g. -serial file:boot.log for
# headless capture, or run without redirection for an interactive console).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
IMG="$HERE/firmware/IoTGoat-x86.img"

exec qemu-system-x86_64 \
  -M q35 -m 256 \
  -drive file="$IMG",format=raw,if=ide \
  -netdev "user,id=n0,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp::8080-192.168.1.1:80,hostfwd=tcp::8443-192.168.1.1:443,hostfwd=tcp::65534-192.168.1.1:65534" \
  -device e1000,netdev=n0 \
  -nographic "$@"
