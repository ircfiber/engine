#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $1 != engine || ! $2 =~ ^[0-9a-f]{40}$ ]]; then
    echo 'Usage: bash scripts/build-artifact.sh engine COMMIT_SHA' >&2
    exit 2
fi

umask 077
mkdir out
builder=$(docker buildx create --driver docker-container)
trap 'docker buildx rm "$builder"' EXIT

docker buildx build --builder "$builder" --platform linux/amd64 \
    -f Containerfile.engine --target runtime-engine --build-arg "GIT_HASH=$2" \
    --provenance=false --output type=docker,dest=out/engine.docker.tar .
chmod 600 out/engine.docker.tar
test -s out/engine.docker.tar
