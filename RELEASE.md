# Release 0.1.0 — status

Built, tested and validated. **PyPI upload is blocked by PyPI's own new-project
rate limit, not by a packaging error**, so the MCP registry entry is not live yet.

| step | state | evidence |
|---|---|---|
| build + `twine check` | done | `dist/gamai_preflight-0.1.0-py3-none-any.whl`, `…tar.gz`, both PASSED |
| install from wheel in a clean venv | done | `gamai-preflight check …` returns a verdict, `gamai-preflight-mcp` exits 0 |
| `pytest -q` | done | 14 passed |
| GitHub repo `gamai-io/gamai-preflight` | done | pushed `main` |
| `mcp-publisher validate server.json` | done | `✅ server.json is valid` |
| PyPI upload | **blocked** | `429 Too many new projects created` on every attempt |
| `mcp-publisher publish` | **blocked** | `400 … PyPI package 'gamai-preflight' not found (status: 404)` |

## Why PyPI refuses

The name is free (`https://pypi.org/pypi/gamai-preflight/json` → 404), so this is
not a name collision. Warehouse caps *new project creation* per account over a
rolling 24 h window; the account already created four new projects in the window:

| project | first upload (UTC) | slot frees |
|---|---|---|
| gamacua | 2026-12-04T20:22 | 2026-12-05T20:22 |
| formfill-broker | 2026-12-04T21:22 | 2026-12-05T21:22 |
| gama-decision-os | 2026-12-04T23:48 | 2026-12-05T23:48 |
| gama-fastpath | 2026-12-05T00:34 | 2026-12-06T00:34 |

Uploads to *existing* projects are unaffected — only `gamai-preflight` as a new
name is refused.

## To finish (after 2026-12-05T20:22Z)

```bash
cd /root/repos/gamai-preflight
set -a && . /root/.gama_api_keys.env && set +a
PYPI_TOKEN="$PYPI_TOKEN" ./scripts/publish.sh
```

The script is idempotent: it uploads only if that version is missing on PyPI,
then logs in to the MCP registry, publishes `server.json` and prints the registry
API answer. Nothing else needs to change — `server.json` already validates
against the 2025-12-11 schema and the README already carries
`<!-- mcp-name: io.github.gamai-io/gamai-preflight -->` as its first line.
