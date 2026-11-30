#!/bin/sh
# Proves SwiftPacketCore (and its tests) build with no libpcap at all.
#
# Run on a machine or container WITHOUT libpcap headers (the stock swift:
# Docker images ship none until libpcap-dev is installed). CI runs this in its
# own job before anything installs libpcap; see .github/workflows/ci.yml.
#
# Extra arguments are passed to both `swift build` invocations (for example
# `--scratch-path DIR` or `-Xswiftc` flags a local toolchain needs).
set -eu

cd "$(dirname "$0")/.."

for header in /usr/include/pcap.h /usr/include/pcap/pcap.h; do
    if [ -e "$header" ]; then
        echo "error: $header exists, so this check would prove nothing." >&2
        echo "Run it where libpcap's development headers are not installed." >&2
        exit 1
    fi
done

echo "libpcap headers absent; building SwiftPacketCore and its tests"
# `--target`, not `--product`: SwiftPM refuses `--product` for automatic
# library products and silently builds the whole package instead.
swift build --target SwiftPacketCore "$@"
swift build --target SwiftPacketCoreTests "$@"
echo "ok: SwiftPacketCore builds without libpcap"
