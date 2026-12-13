#!/usr/bin/env bash
# Check exact upstream snapshots without running the downloaded skill code.
set -euo pipefail
cd "$(dirname "$0")/.."
sources=$(mktemp -d)
trap 'rm -rf -- "$sources"' EXIT
manifest=.claude-plugin/marketplace.json
jq -e '.name == "meerkatia" and ([.plugins[].name] | sort) == ["arche","de-arsenal","fons","guardmeerkat"]' "$manifest" >/dev/null
for name in arche fons de-arsenal guardmeerkat; do
  url="https://github.com/Meerkatia/$name.git"
  sha=$(jq -er --arg name "$name" --arg url "$url" '
    .plugins[] | select(.name == $name and .source.url == $url) |
    .source.sha | select(test("^[0-9a-f]{40}$"))' "$manifest")
  repo="$sources/$name"
  git init -q "$repo"
  git -C "$repo" fetch --quiet --no-tags --depth=1 "$url" "$sha"
  if [[ "$name" == guardmeerkat ]]; then
    path=.claude-plugin/plugin.json
    kind=url
    expected=""
  else
    path="plugins/$name/.claude-plugin/plugin.json"
    kind=git-subdir
    expected="plugins/$name"
  fi
  jq -e --arg name "$name" --arg kind "$kind" --arg path "$expected" '.plugins[] | select(.name == $name) | .source | .source == $kind and (.path // "") == $path' "$manifest" >/dev/null
  git -C "$repo" show "$sha:$path" | jq -e --arg name "$name" '.name == $name' >/dev/null
  echo "$name  $sha"
done
python3 scripts/sync_codex.py "$sources" --check
