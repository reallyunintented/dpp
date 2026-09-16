#!/bin/sh
set -eu

shared=0
for arg in "$@"; do
    case "$arg" in
        -shared|-Bshareable|-G) shared=1 ;;
    esac
done

if [ "$shared" -eq 0 ]; then
    set -- /usr/lib/x86_64-linux-gnu/Scrt1.o /usr/lib/x86_64-linux-gnu/crti.o "$@" -dynamic-linker /lib64/ld-linux-x86-64.so.2 /usr/lib/x86_64-linux-gnu/crtn.o
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM
ln -s /lib/x86_64-linux-gnu/libgcc_s.so.1 "$tmpdir/libgcc_s.so"
exec /usr/bin/ld -L"$tmpdir" -L/lib/x86_64-linux-gnu -L/usr/lib/x86_64-linux-gnu "$@"
