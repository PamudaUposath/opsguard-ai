#!/usr/bin/env bash
# OpsGuard AI - M0 environment check (Linux/macOS/Git Bash). Prints versions only; no secrets.
echo "== OS ==";      uname -srm; echo "SHELL=$SHELL"
for c in git python3 python pip node npm docker uv ollama; do
  printf "%-8s " "$c"; command -v "$c" >/dev/null && ("$c" --version 2>&1 | head -1) || echo "NOT FOUND"
done
echo "== Docker Compose =="; docker compose version 2>&1 | head -1
echo "== RAM ==";     (free -h 2>/dev/null | head -2) || sysctl -n hw.memsize 2>/dev/null
echo "== Ollama models =="; ollama list 2>&1
echo "== qwen3.5:4b capabilities =="; ollama show qwen3.5:4b 2>&1 | sed -n '1,25p'
echo "== Port 8090 (ThunderID) in use? =="; (ss -ltn 2>/dev/null || netstat -an 2>/dev/null) | grep -E '[:.]8090\b' || echo "free"
