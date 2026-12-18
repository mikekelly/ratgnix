#!/usr/bin/env bash
# Fetch and build the proxy that ratgnix is compared against: a pinned nginx,
# with PCRE2 for its `return` directive, both checked by hash.
#
#   tools/reference.sh fetch DIR   download the two archives (needs network)
#   tools/reference.sh build DIR   compile them (no network: run in the sandbox)
#
# The result is DIR/nginx/sbin/nginx. The flags are the ones a distribution
# would use for the features under test, without gzip.
set -euo pipefail
nginx=nginx-1.30.9
nginx_sha256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039
pcre2=pcre2-10.50
pcre2_sha256=6b82c13aec938cc8187e31d067277160ebd2262524c3ecd2dbf392511d623e4d

step=${1:?fetch or build}
dir=${2:?a directory for the reference build}
mkdir -p "$dir"
cd "$dir"
dir=$PWD

check() {
    echo "$2  $1" | sha256sum --check --quiet -
}

case "$step" in
fetch)
    test -f "$nginx.tar.gz" || curl -fsSL -o "$nginx.tar.gz" "https://nginx.org/download/$nginx.tar.gz"
    test -f "$pcre2.tar.gz" || curl -fsSL -o "$pcre2.tar.gz" \
        "https://github.com/PCRE2Project/pcre2/releases/download/$pcre2/$pcre2.tar.gz"
    check "$nginx.tar.gz" "$nginx_sha256"
    check "$pcre2.tar.gz" "$pcre2_sha256"
    ;;
build)
    check "$nginx.tar.gz" "$nginx_sha256"
    check "$pcre2.tar.gz" "$pcre2_sha256"
    rm -rf "$nginx" "$pcre2" nginx
    tar xzf "$nginx.tar.gz"
    tar xzf "$pcre2.tar.gz"
    cd "$nginx"
    ./configure --prefix="$dir/nginx" --with-pcre="../$pcre2" --with-cc-opt=-O2 \
        --without-http_gzip_module \
        --with-http_ssl_module --with-http_v2_module --with-http_v3_module >"$dir/configure.log"
    make -j"$(nproc)" >"$dir/make.log" 2>&1
    make install >>"$dir/make.log" 2>&1
    "$dir/nginx/sbin/nginx" -V
    ;;
*)
    echo "usage: tools/reference.sh fetch|build DIR" >&2
    exit 2
    ;;
esac
