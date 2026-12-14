#!/usr/bin/env bash
# Build HashLockAccount and copy its ABI and creation bytecode into the web UI.
set -euo pipefail
cd "$(dirname "$0")/.."
forge build --silent
jq '{abi: .abi, bytecode: .bytecode.object}' out/HashLockAccount.sol/HashLockAccount.json > site/contracts/HashLockAccount.json
echo "wrote site/contracts/HashLockAccount.json"
