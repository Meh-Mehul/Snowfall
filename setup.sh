#!/bin/bash
set -e
cd "$(dirname "$0")"

echo "Setting up Snowfall"
echo "Make sure you have Go, clang and the libbpf headers (libbpf-dev) installed"
echo "[1/3] generating BPF loaders..."
go generate ./...
echo "[2/3] mounting bpf filesystem for stateful maps..."
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
echo "[3/3] building program..."
go build .
echo "Snowfall is built! You can now run: sudo ./snowctl <args>"
