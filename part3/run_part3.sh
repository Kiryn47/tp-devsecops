#!/usr/bin/env bash
set -euo pipefail
SECRET="${1:?usage: run_part3.sh SECRET_EN_CLAIR REMOTE_URL}"
REMOTE="${2:?usage: run_part3.sh SECRET_EN_CLAIR REMOTE_URL}"
git clone --mirror "$REMOTE" repo-clean.git
cd repo-clean.git
printf '%s==>***REDACTED_SECRET***\n' "$SECRET" > ../replacements.txt
git filter-repo --replace-text ../replacements.txt
git filter-repo --invert-paths --path .env --force
git remote add origin "$REMOTE"
git push --force --all
git push --force --tags
