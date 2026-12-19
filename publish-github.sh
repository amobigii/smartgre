#!/usr/bin/env bash
# Create a PRIVATE GitHub repository from this directory and push it.
#   bash publish-github.sh [repo-name]
# Needs ONE of:  the GitHub CLI logged in (gh auth login)   or   export GITHUB_TOKEN=<token with "repo" scope>
set -euo pipefail
NAME="${1:-smartgre}"
cd "$(dirname "${BASH_SOURCE[0]}")"
git rev-parse --git-dir >/dev/null 2>&1 || { git init -q -b main; git add -A; git commit -q -m "smartgre: initial import"; }

if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
  gh repo create "$NAME" --private --source . --remote origin --push
  echo "done: $(gh repo view "$NAME" --json url -q .url)"
  exit 0
fi

: "${GITHUB_TOKEN:?install the GitHub CLI and run 'gh auth login', or export GITHUB_TOKEN (scope: repo)}"
user=$(curl -fsS -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user | sed -n 's/.*"login": *"\([^"]*\)".*/\1/p' | head -1)
[ -n "$user" ] || { echo "token rejected by GitHub"; exit 1; }
curl -fsS -X POST -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" \
  https://api.github.com/user/repos -d "{\"name\":\"$NAME\",\"private\":true}" >/dev/null
git remote remove origin 2>/dev/null || true
git remote add origin "https://github.com/$user/$NAME.git"
auth=$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)
git -c "http.extraheader=Authorization: Basic $auth" push -u origin main
echo "done: https://github.com/$user/$NAME (private)"
