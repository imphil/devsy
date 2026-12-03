#!/bin/sh
# credential-proxy holder|proxy|redirect
#
# holder   owns the network namespace; sleeps until stopped.
# proxy    waits until Devsy has written its configuration into the tmpfs at
#          /run/credential-proxy (the file "ready" comes last), then runs
#          Envoy. Runs as uid 101.
# redirect sends the namespace's outbound TCP 443 to the proxy, except the
#          proxy's own traffic (uid 101) and loopback. Needs NET_ADMIN; does
#          nothing when the rules are already there.
set -eu

RUN_DIR=/run/credential-proxy
PROXY_UID=101
PROXY_PORT=15001
CHAIN=DEVSY_CREDENTIAL_PROXY

case "${1:-}" in
holder)
  trap 'exit 0' TERM INT
  sleep infinity &
  wait
  ;;
proxy)
  until [ -f "$RUN_DIR/ready" ]; do sleep 0.2; done
  # Upstream trust: the image's bundle plus any extra certificates.
  cat /etc/ssl/certs/ca-certificates.crt >"$RUN_DIR/upstream-ca.pem"
  if [ -f "$RUN_DIR/upstream-extra.pem" ]; then
    cat "$RUN_DIR/upstream-extra.pem" >>"$RUN_DIR/upstream-ca.pem"
  fi
  exec envoy -c "$RUN_DIR/envoy.yaml" --log-level warn
  ;;
redirect)
  if iptables -t nat -C OUTPUT -p tcp -j "$CHAIN" 2>/dev/null; then
    exit 0
  fi
  iptables -t nat -N "$CHAIN" 2>/dev/null || iptables -t nat -F "$CHAIN"
  iptables -t nat -A "$CHAIN" -m owner --uid-owner "$PROXY_UID" -j RETURN
  iptables -t nat -A "$CHAIN" -d 127.0.0.0/8 -j RETURN
  iptables -t nat -A "$CHAIN" -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT"
  iptables -t nat -A OUTPUT -p tcp -j "$CHAIN"
  ;;
*)
  echo "usage: credential-proxy holder|proxy|redirect" >&2
  exit 2
  ;;
esac
