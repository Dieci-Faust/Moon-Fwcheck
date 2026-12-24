#!/usr/bin/env bash
# Run on a clean Linux x86-64 Actions runner. Pin both archives before extraction.
set -euo pipefail
[[ "$(uname -sm)" == "Linux x86_64" ]]
export MOON_HOME="$RUNNER_TEMP/m9-moon"
mkdir "$MOON_HOME"
cd "$RUNNER_TEMP"

release=1.0.0-rc3%2B59b6157b9
base=https://cli.moonbitlang.com
curl -fsSL --retry 3 -o moonbit.tar.gz "$base/binaries/$release/moonbit-linux-x86_64.tar.gz"
curl -fsSL --retry 3 -o core.tar.gz "$base/cores/core-$release.tar.gz"
sha256sum -c - <<'HASHES'
578dae6dfa7abb5d2a3e7c5072457daeacfeb0ae025623a987a576d43cc10e74  moonbit.tar.gz
29b5deb23d0deee17dfac59f71a68e74df41d5c6fc3a94a8029a50404c88c5e8  core.tar.gz
HASHES

tar -xzf moonbit.tar.gz -C "$MOON_HOME"
tar -xzf core.tar.gz -C "$MOON_HOME/lib"
chmod +x "$MOON_HOME"/bin/* "$MOON_HOME"/bin/internal/tcc
export PATH="$MOON_HOME/bin:$PATH"
moon -C "$MOON_HOME/lib/core" bundle --warn-list -a --all
moon version --all
echo "MOON_HOME=$MOON_HOME" >> "$GITHUB_ENV"
echo "$MOON_HOME/bin" >> "$GITHUB_PATH"
