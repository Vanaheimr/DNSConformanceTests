#!/bin/sh
# Build Apple's mDNSResponder - mdnsd, dns-sd and the Discovery Proxy dnssd-proxy
# (RFC 8766), which serves DNS Push Notifications (RFC 8765) over TLS - for
# DnssdProxyPushInteropTests: an implementation of DNS Push with nothing of
# Hermod in it.
#
# Run once per machine:
#     wsl -u root -e sh interop/mdnsresponder/build-mdnsresponder.sh
#
# Needs: git, gcc, make, libmbedtls-dev (and openssl, which the fixture uses
# for the proxy's certificate). Debian does not package mDNSResponder.
#
# Built into /opt/mDNSResponder, or $MDNSRESPONDER_DIR; the fixture looks in the
# same place. Nothing is installed: the fixture runs the binaries where they are.
#
# One patch is applied, dnssd-proxy-tls-read.patch beside this script: without
# it the proxy answers a client that writes a message's length and the message
# in one TLS record - as RFC 7766 section 8 asks - only once it hangs up.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${MDNSRESPONDER_DIR:-/opt/mDNSResponder}"
REPO="https://github.com/apple-oss-distributions/mDNSResponder.git"
TAG="mDNSResponder-2881.0.25"

if [ ! -d "$SRC/.git" ]; then
    rm -rf "$SRC"
    git clone --depth 1 --branch "$TAG" "$REPO" "$SRC"
fi

cd "$SRC"

# The checkout may hold this suite's patch already; anything else is left alone.
# A checkout on Windows may have turned the patch's line ends into CRLF.
tr -d '\r' < "$HERE/dnssd-proxy-tls-read.patch" > /tmp/dnssd-proxy-tls-read.patch
if git apply --check /tmp/dnssd-proxy-tls-read.patch 2>/dev/null; then
    git apply /tmp/dnssd-proxy-tls-read.patch
elif ! git apply --reverse --check /tmp/dnssd-proxy-tls-read.patch 2>/dev/null; then
    echo "$SRC holds changes this script does not know: left as it is." >&2
    exit 1
fi
rm -f /tmp/dnssd-proxy-tls-read.patch

# mdnsd, libdns_sd.so and dns-sd.
cd "$SRC/mDNSPosix"
make os=linux Daemon libdns_sd Clients

# The proxy. "setup" makes the object directories; it races a parallel build.
cd "$SRC/ServiceRegistration"
make setup
make build/dnssd-proxy

ls -l "$SRC/mDNSPosix/build/prod/mdnsd" "$SRC/Clients/build/dns-sd" "$SRC/ServiceRegistration/build/dnssd-proxy"
