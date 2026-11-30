#!/usr/bin/env bash
# Builds the three lab images if they are missing:
#   vrnetlab/mikrotik_routeros:<ver>  from MikroTik's official CHR disk image
#   vrnetlab/opnsense:<release>.0     from OPNsense's official nano image
#   msp-lab/debian:trixie             from lab/images/debian
# Router and firewall images are wrapped with the containerlab fork of vrnetlab, pinned below.
set -euo pipefail

ROUTEROS_VERSION=${ROUTEROS_VERSION:-7.23.5}
OPNSENSE_RELEASE=${OPNSENSE_RELEASE:-26.7}
VRNETLAB_COMMIT=a1317788cc9b43e2bce69bf61f800f190584e971
OPNSENSE_MIRROR=${OPNSENSE_MIRROR:-https://pkg.opnsense.org/releases}

here=$(cd "$(dirname "$0")/.." && pwd)
work=${LAB_BUILD_DIR:-$here/.build}
mkdir -p "$work"

have_image() { docker image inspect "$1" > /dev/null 2>&1; }

fetch_vrnetlab() {
    if [ ! -d "$work/vrnetlab/.git" ]; then
        git clone --quiet https://github.com/srl-labs/vrnetlab.git "$work/vrnetlab"
    fi
    git -C "$work/vrnetlab" fetch --quiet origin "$VRNETLAB_COMMIT"
    git -C "$work/vrnetlab" checkout --quiet "$VRNETLAB_COMMIT"
}

build_routeros() {
    local image=vrnetlab/mikrotik_routeros:$ROUTEROS_VERSION
    if have_image "$image"; then echo "have $image"; return; fi
    fetch_vrnetlab
    local dir=$work/vrnetlab/mikrotik/routeros
    local zip=$work/chr-$ROUTEROS_VERSION.vmdk.zip
    [ -s "$zip" ] || curl -fsSL -o "$zip" \
        "https://download.mikrotik.com/routeros/$ROUTEROS_VERSION/chr-$ROUTEROS_VERSION.vmdk.zip"
    unzip -o -q "$zip" -d "$dir"
    make -C "$dir" docker-image
    rm -f "$dir"/*.vmdk
    have_image "$image" || { echo "expected $image after the build" >&2; exit 1; }
}

build_opnsense() {
    # vrnetlab tags the image from a three-part version in the disk file name.
    local image=vrnetlab/opnsense:$OPNSENSE_RELEASE.0
    if have_image "$image"; then echo "have $image"; return; fi
    fetch_vrnetlab
    local dir=$work/vrnetlab/opnsense
    local name=OPNsense-$OPNSENSE_RELEASE-nano-amd64.img
    [ -s "$work/$name.bz2" ] || curl -fsSL -o "$work/$name.bz2" \
        "$OPNSENSE_MIRROR/$OPNSENSE_RELEASE/$name.bz2"
    [ -s "$work/$name" ] || bunzip2 -k -f "$work/$name.bz2"
    qemu-img convert -f raw -O qcow2 "$work/$name" "$dir/OPNsense-$OPNSENSE_RELEASE.0.qcow2"
    # The raw image is several GB; only the compressed download is worth keeping.
    rm -f "$work/$name"
    make -C "$dir" build
    rm -f "$dir"/*.qcow2
    have_image "$image" || { echo "expected $image after the build" >&2; exit 1; }
}

build_debian() {
    docker build --quiet -t msp-lab/debian:trixie "$here/images/debian" > /dev/null
    echo "built msp-lab/debian:trixie"
}

build_debian
build_routeros
build_opnsense
