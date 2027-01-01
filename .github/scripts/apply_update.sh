#!/usr/bin/env bash
# Applies the result of an automated update workflow (update-patcher-support-pkg.yml,
# update-kexts.yml, update-efi-payloads.yml, update-opencore.yml) to a checkout of the
# commit the update started from, so test-update.yml can test the tree the PR would contain.
#
# The update jobs read code and files from other repositories, so their result is only
# applied if it changes nothing but the files the update is meant to change (the same
# rule the propose jobs enforce before pushing). Nothing in the result is run here.
#
# The input folder holds either
#   update.bundle  commits on top of BASE_SHA (update-patcher-support-pkg.yml); only a
#                  plain line of commits committed by github-actions[bot] is accepted
#   one *.patch    a staged diff (update-kexts.yml, update-efi-payloads.yml,
#                  update-opencore.yml); it's applied and committed locally as
#                  github-actions[bot]
#
# Run a copy outside REPO_DIR: applying the update rewrites files there.
#
# Usage: apply_update.sh REPO_DIR INPUT_DIR BASE_SHA ALLOWED_PATHS_REGEX
# Exit:  0 = applied (the changed files are printed), 1 = refused or failed
set -euo pipefail

if [ $# -ne 4 ]; then
  echo "Usage: $0 REPO_DIR INPUT_DIR BASE_SHA ALLOWED_PATHS_REGEX" >&2
  exit 1
fi
repo=$1
# git -C resolves relative paths inside REPO_DIR
in=$(realpath "$2")
base=$3
allowed=$4
bot="41898282+github-actions[bot]@users.noreply.github.com"

git -C "$repo" config core.hooksPath /dev/null

if [ "$(git -C "$repo" rev-parse HEAD)" != "$(git -C "$repo" rev-parse "$base^{commit}")" ]; then
  echo "::error::$repo isn't checked out at $base."
  exit 1
fi

check_paths() {
  local outside
  outside=$(git -C "$repo" diff --name-only --no-renames "$base" "$1" | grep -vE "$allowed" || true)
  if [ -n "$outside" ]; then
    echo "::error::The update changes files it shouldn't touch:"
    echo "$outside"
    exit 1
  fi
}

shopt -s nullglob
patches=("$in"/*.patch)
if [ -f "$in/update.bundle" ]; then
  git -C "$repo" bundle verify -q "$in/update.bundle"
  git -C "$repo" fetch -q "$in/update.bundle" "HEAD:refs/update/test"
  update=$(git -C "$repo" rev-parse refs/update/test)
  if ! git -C "$repo" merge-base --is-ancestor "$base" "$update"; then
    echo "::error::The update doesn't build on $base."; exit 1
  fi
  if git -C "$repo" rev-list --min-parents=2 "$base..$update" | grep -q .; then
    echo "::error::The update contains merge commits."; exit 1
  fi
  if git -C "$repo" log --format='%ce' "$base..$update" | grep -vqxF "$bot"; then
    echo "::error::The update contains commits not committed by github-actions[bot]."; exit 1
  fi
  check_paths "$update"
  git -C "$repo" checkout -q --detach "$update"
elif [ ${#patches[@]} -eq 1 ]; then
  # Check the file names before anything is written
  outside=$(git -C "$repo" apply --numstat -z "${patches[0]}" | tr '\0' '\n' \
    | sed -E 's/^[0-9-]+\t[0-9-]+\t//' | grep -v '^$' | grep -vE "$allowed" || true)
  if [ -n "$outside" ]; then
    echo "::error::The update changes files it shouldn't touch:"
    echo "$outside"
    exit 1
  fi
  git -C "$repo" apply --index "${patches[0]}"
  git -C "$repo" -c user.name="github-actions[bot]" -c user.email="$bot" \
    commit -q -m "Automated update under test"
  check_paths HEAD
else
  echo "::error::$in holds neither update.bundle nor exactly one .patch file."
  exit 1
fi

echo "Applied the update on top of ${base:0:12}. Changed files:"
git -C "$repo" diff --name-status --no-renames "$base" HEAD
