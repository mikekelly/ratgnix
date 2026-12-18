#!/usr/bin/env bash
# Fetch the pinned Rattle source and a prebuilt compiler for it.
# Only for a disposable Linux builder. The compiler binary is a third-party
# build, so run it and everything it produces inside a sandbox.
set -euo pipefail
dest=${1:?pass a new directory for the Rattle checkout}
ref=3237c1496bb7566637d2bacf51c67d8c984d4e56
mkdir "$dest"
cd "$dest"
curl -fsSL --retry 3 "https://codeload.github.com/anthropics/rattle/tar.gz/$ref" -o source.tar.gz
echo '4e5d430bc3da0ac290af65d97899923e08cb2941e95258d198666c8b752446f0  source.tar.gz' | sha256sum -c -
tar xzf source.tar.gz --strip-components=1
rm source.tar.gz
curl -fsSL --retry 3 https://github.com/aarondcarr/rattle-automata/releases/download/build-3237c1496/rattle-3237c1496-x86_64-linux.tar.gz -o binary.tar.gz
echo 'b789cff3596df023e9e2111917d9581af5771f19610c300db3619bec0fd88441  binary.tar.gz' | sha256sum -c -
mkdir -p rattle/build
tar xzf binary.tar.gz -C rattle/build rattle notices
rm binary.tar.gz
echo 'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  rattle/build/rattle' | sha256sum -c -
