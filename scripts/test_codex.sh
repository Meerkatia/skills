#!/usr/bin/env bash
# Pass Meerkatia/skills to check the public GitHub installation.
set -euo pipefail
cd "$(dirname "$0")/.."
export CODEX_HOME
CODEX_HOME=$(mktemp -d)
trap 'rm -rf -- "$CODEX_HOME"' EXIT
codex plugin marketplace add "${1:-$PWD}"
for name in arche fons de-arsenal guardmeerkat; do
  codex plugin add "$name@meerkatia"
  installed=("$CODEX_HOME/plugins/cache/meerkatia/$name"/*)
  test -s "${installed[0]}/skills/$name/SKILL.md"
  diff -r "plugins/$name/skills" "${installed[0]}/skills"
done
