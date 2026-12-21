#!/bin/sh
# Stand-in for `docker` inside the corpus container, which has no Docker.
#
# Some CDK constructs build a Docker image while the app is synthesized, to bundle an
# asset in it or to copy an asset out of it. When synthesis is retried with asset
# bundling off, this file is first on the search path as `docker`. It lets the four
# commands that those constructs use "succeed" without doing anything, so that the app
# can go on to write its templates, and refuses every other command:
#
#   docker build   builds nothing
#   docker create  prints a made-up container id
#   docker cp      puts one placeholder file where the asset would have been copied
#   docker rm      removes nothing
#
# No image is built and nothing runs. What an asset would have held is not part of
# what is scanned; a template only refers to it by a hash.
case "${1:-}" in
    build | rm)
        exit 0
        ;;
    create)
        echo "0000000000000000000000000000000000000000000000000000000000000000"
        exit 0
        ;;
    cp)
        for destination in "$@"; do :; done
        mkdir -p "${destination}"
        echo "This asset was not built: the corpus container has no Docker." \
            > "${destination}/THREATCODE_CORPUS_PLACEHOLDER.txt"
        exit 0
        ;;
    *)
        echo "docker is not available in the corpus container: refused 'docker $*'" >&2
        exit 125
        ;;
esac
