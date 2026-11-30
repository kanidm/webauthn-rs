#!/bin/bash
# Run `wasm-pack test` for multiple crates.

set -e
readonly BROWSER="$1"

if [ -z "$BROWSER" ]
then
    echo "Missing browser option, eg: --chrome, --firefox, --node, --safari"
    exit 1
fi

case "$BROWSER" in
    --node)
        OPTS=""
        ;;

    --*)
        OPTS="--headless"
        export WASM_BINDGEN_USE_BROWSER=1
        ;;

    *)
        echo "Missing browser option, eg: --chrome, --firefox, --node, --safari"
        exit 1
        ;;
esac

while shift
do
    TARGET="$1"
    if [ -z "$1" ]
    then
        continue
    fi

    echo "** Running WASM $BROWSER test for: $TARGET"
    wasm-pack test $OPTS "$BROWSER" "$1"
    echo ""
done
