#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
python3 -m shareguard.server "${1:-8090}"
