#!/usr/bin/env bash
# Builds the three lab images if they are missing:
#   vrnetlab/mikrotik_routeros:<ver>  from MikroTik's official CHR disk image
#   vrnetlab/opnsense:<release>.0     from OPNsense's official nano image
#   msp-lab/debian:trixie             from lab/images/debian
# Router and firewall images are wrapped with the containerlab fork of vrnetlab, pinned below.
# A build cut short (a power cut, Ctrl-C) can be run again: nothing it leaves behind is taken
# for finished work.
set -euo pipefail

ROUTEROS_VERSION=${ROUTEROS_VERSION:-7.23.5}
OPNSENSE_RELEASE=${OPNSENSE_RELEASE:-26.7}
VRNETLAB_REPO=https://github.com/srl-labs/vrnetlab.git
VRNETLAB_COMMIT=a1317788cc9b43e2bce69bf61f800f190584e971
OPNSENSE_MIRROR=${OPNSENSE_MIRROR:-https://pkg.opnsense.org/releases}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=${LAB_BUILD_DIR:-$here/.build}

have_image() { docker image inspect "$1" > /dev/null 2>&1; }

# unpack URL ARCHIVE COMMAND...: runs COMMAND with ARCHIVE as its last argument, downloading
# the archive first if an earlier run has not. A download gets the archive's name only once
# it is complete, and unpacking checks the archive's own checksums, so an archive damaged
# since (by a power cut, say) fails to unpack and is downloaded again.
unpack() {
    local url=$1 archive=$2
    shift 2
    if [ -e "$archive" ]; then
        if "$@" "$archive"; then return 0; fi
        echo "$archive does not unpack; downloading it again" >&2
    fi
    curl -fsSL -o "$archive.part" "$url"
    mv "$archive.part" "$archive"
    "$@" "$archive"
}

fetch_vrnetlab() {
    local repo=$work/vrnetlab
    if [ ! -d "$repo/.git" ]; then
        # cloned beside its final name, so a clone cut short is never taken for a finished one
        rm -rf "$repo.part"
        git clone --quiet "$VRNETLAB_REPO" "$repo.part"
        mv "$repo.part" "$repo"
    fi
    git -C "$repo" fetch --quiet origin "$VRNETLAB_COMMIT"
    # --force restores any file an interrupted build left changed or cut short
    git -C "$repo" checkout --quiet --force "$VRNETLAB_COMMIT"
}

build_routeros() {
    local image=vrnetlab/mikrotik_routeros:$ROUTEROS_VERSION
    if have_image "$image"; then echo "have $image"; return; fi
    fetch_vrnetlab
    local dir=$work/vrnetlab/mikrotik/routeros
    unpack "https://download.mikrotik.com/routeros/$ROUTEROS_VERSION/chr-$ROUTEROS_VERSION.vmdk.zip" \
        "$work/chr-$ROUTEROS_VERSION.vmdk.zip" unzip -o -q -d "$dir"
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
    # Unpacked on every build: a raw image left by an interrupted run would convert without an
    # error into a disk that cannot boot.
    unpack "$OPNSENSE_MIRROR/$OPNSENSE_RELEASE/$name.bz2" "$work/$name.bz2" bunzip2 -k -f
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

main() {
    mkdir -p "$work"
    build_debian
    build_routeros
    build_opnsense
}

# Run as a script it builds; the tests source it to call its functions on their own.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main
fi
