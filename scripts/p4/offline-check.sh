#!/usr/bin/env bash
set -Eeuo pipefail
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cp -r agent "$scratch/agent"
cp scripts/p4/qa/additional_test.go "$scratch/agent/"
go -C "$scratch/agent" test -race -c -o "$scratch/check"
CGO_ENABLED=0 go -C agent build -trimpath -o "$scratch/agent-bin" .
# Only a transient runner namespace. Keep the least-privileged runner identity for the binaries.
sudo -n unshare --net bash -eu -c '
  ip link set lo up
  # Query netlink in this namespace; sysfs can retain the parent mount namespace.
  interfaces=$(ip -o link show | wc -l)
  echo "Network namespace interfaces: $interfaces"
  test "$interfaces" -eq 1
  test -z "$(ip route show default)"
  runuser -u "$2" -- "$1/agent-bin" --mode mock --check-config
  runuser -u "$2" -- "$1/agent-bin" --self-test
  if runuser -u "$2" -- env CI=true YANDEX_REGION=kz YANDEX_API_KEY=public-test-value DEEPSEEK_API_KEY=public-test-value "$1/agent-bin" --mode live --check-config; then exit 1; fi
  runuser -u "$2" -- "$1/check" -test.v -test.run "^TestExtra"
' bash "$scratch" "$(id -un)"
