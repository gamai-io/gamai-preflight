#!/usr/bin/env bash
# Idempotent release: PyPI first (the MCP registry fetches the package README to
# verify the mcp-name marker), then the MCP registry, then the registry API check.
#
#   PYPI_TOKEN=... ./scripts/publish.sh
#
# PyPI rate-limits new project creation (HTTP 429 "Too many new projects
# created") per account/rolling 24h. If the upload is refused, nothing is
# broken: re-run the script when a slot frees.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${PYPI_TOKEN:?set PYPI_TOKEN (pypi-... token, uploads as __token__)}"
VERSION="$(python3 -c 'import tomllib;print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')"

if ! curl -fsS "https://pypi.org/pypi/gamai-preflight/${VERSION}/json" >/dev/null 2>&1; then
  rm -rf dist build ./*.egg-info
  python3 -m build
  python3 -m twine check dist/*
  python3 -m twine upload --non-interactive -u __token__ -p "$PYPI_TOKEN" dist/*
else
  echo "PyPI already has gamai-preflight ${VERSION}, skipping upload"
fi

if [ -x /tmp/mcp-publisher ]; then
  ( cd /tmp && ./mcp-publisher login github --token "$(cat /root/.secrets/github_classic_pat)" )
  /tmp/mcp-publisher publish server.json
fi

curl -s "https://registry.modelcontextprotocol.io/v0/servers?search=gamai-preflight" | head -c 600; echo
