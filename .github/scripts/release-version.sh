#!/usr/bin/env bash
set -euo pipefail

mode=$1
image=$2
version=$3
digest=$4
[[ "$mode" == publish || "$mode" == verify ]]
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$ ]]
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]

ref="$image:$version"
if existing=$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}' 2>&1); then
  if [[ "$existing" != "$digest" ]]; then
    echo "::error::Version $version already exists with a different digest"
    exit 1
  fi
  echo "Version $version exists with the expected digest"
else
  # Only an explicit missing manifest permits publishing a new version.
  if [[ "$mode" != publish || "$existing" != "ERROR: $ref: not found" ]]; then
    echo "::error::Could not establish whether version $version exists"
    exit 1
  fi
  docker buildx imagetools create --prefer-index=false -t "$ref" "$image@$digest"
fi
[[ "$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}')" == "$digest" ]]
