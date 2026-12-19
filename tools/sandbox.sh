#!/usr/bin/env bash
# Run a command next to the pinned compiler with no network, no capabilities,
# a memory limit, and a read-only view of the toolchain and of this project.
#
#   RATGNIX_BUILDER  a directory holding upstream/ (from preview-toolchain.sh)
#                    and work/, the only writable path inside
#   RATGNIX_MEMORY   the memory limit, 1500M by default
set -euo pipefail
if (( $# == 0 )) || [[ -z $1 || $1 == -* ]]; then
    echo "usage: sandbox.sh COMMAND [ARG ...]" >&2
    exit 2
fi
unset CDPATH
builder=$(cd -- "${RATGNIX_BUILDER:?set RATGNIX_BUILDER to the builder directory}" && pwd -P)
project=$(cd -- "${RATGNIX_PROJECT:-$(dirname -- "$0")/..}" && pwd -P)
if [[ -L $builder/work ]]; then
    echo "sandbox work directory must be a private directory" >&2
    exit 2
fi
mkdir -p -- "$builder/work"
ulimit -c 0
exec systemd-run --user --scope --quiet \
    -p MemoryMax="${RATGNIX_MEMORY:-1500M}" -p MemorySwapMax=128M -p TasksMax=512 -- \
    nice -n 10 bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /etc/alternatives /etc/alternatives \
    --tmpfs /tmp --dev /dev --proc /proc \
    --ro-bind "$builder/upstream" /upstream --symlink /upstream /rattle \
    --ro-bind "$project" /ratgnix \
    --bind "$builder/work" /work --chdir /ratgnix \
    --clearenv --setenv HOME /work --setenv LANG C.UTF-8 \
    --setenv PATH /usr/bin:/upstream/rattle/build \
    --setenv ANTT_CACHE_DIR /work/cache \
    -- "$@"
