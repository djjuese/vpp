#!/usr/bin/env bash
# Use configured, out-of-tree builds. Do not install or restart any service.
set -euo pipefail
if (( $# != 4 )); then
    echo "usage: $0 VPP_BUILD SWAN_BUILD SWAN_FAST_BUILD NEW_OUTPUT_DIR" >&2
    exit 2
fi
vpp=$(realpath "$(dirname "$0")/../..")
swan=$(realpath "$vpp/../strongswan")
vb=$(realpath "$1")
sb=$(realpath "$2")
fast=$(realpath "$3")
mkdir -m 700 "$4"
out=$(realpath "$4")
mkdir "$out"/{bin,vpp_plugins,kernel}
lib=lib/x86_64-linux-gnu
jobs=${JOBS:-8}
ninja -j "$jobs" -C "$vb" "$lib"/{libvlib.so.27.02,libvnet.so.27.02,vpp_plugins/ike_ring_plugin.so}
for f in libvlib.so.27.02 libvnet.so.27.02; do
    strip --strip-unneeded -o "$out/bin/$f" "$vb/$lib/$f"
done
strip --strip-unneeded -o "$out/vpp_plugins/ike_ring_plugin.so" "$vb/$lib/vpp_plugins/ike_ring_plugin.so"
for f in libstrongswan libcharon; do
    make -C "$fast/src/$f" -j "$jobs" "$f.la"
    strip --strip-unneeded -o "$out/bin/$f.so.0" "$fast/src/$f/.libs/$f.so.0"
done
build_plugin() {
    local dir=$1 name=libstrongswan-$2
    make -C "$dir" -j "$jobs" "$name.la"
    strip --strip-unneeded -o "$out/bin/$name.so${3:-}" "$dir/.libs/$name.so"
}
build_plugin "$fast/src/libstrongswan/plugins/tsse" tsse .ike20
build_plugin "$sb/src/libcharon/plugins/vici" vici
gcc -O3 -march=native -Wall -Wno-format -fPIC -shared -include "$sb/config.h" \
    -I"$swan/src/libstrongswan" -I"$swan/src/libcharon" \
    "$swan"/src/libcharon/plugins/socket_ike_ring/*.c -o "$out/bin/libstrongswan-socket-ike-ring.so"
cp "$vpp"/extras/strongswan/vpp_sswan/*.{c,h} "$vpp"/extras/strongswan/vpp_sswan/Makefile "$out/kernel"
make -C "$out/kernel" -j "$jobs" plugin CONFIGH="$sb/config.h" SWANDIR="$swan" VPPDIR="$vpp/src" \
    VPPLIBS="$vb/$lib" CFLAGS="-O3 -Wall -fPIC -I$vb/CMakeFiles"
strip --strip-unneeded -o "$out/bin/libstrongswan-kernel-vpp.so" "$out/kernel/libstrongswan-kernel-vpp.so"
