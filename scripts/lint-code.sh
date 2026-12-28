#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if grep -rnE '(^|\s)(//|/\*)(\s|$)|^\s*\*' --include='*.js' src test scripts; then
  echo "lint-code: comments are not allowed (see above)" >&2
  exit 1
fi
if grep -rnE '^\s*#' --include='*.sh' --include='*.yml' scripts .github action.yml | grep -vE ':1:#!'; then
  echo "lint-code: comments are not allowed (see above)" >&2
  exit 1
fi
echo "lint-code: ok"
