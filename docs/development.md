# Development and verification

Create a Python 3.14 environment with the supported SDK, Auth and SQLite
packages from PyPI.

```sh
uv venv --python 3.14
uv pip install --python .venv/bin/python --no-sources --prerelease disallow --group dev -e '.[operator]'
.venv/bin/pytest -q
.venv/bin/ruff check src tests examples
```

Tests use real managed SQLite and Authlib grants. They cover PKCE rejection,
resource binding, one-use codes, refresh rotation/replay, browser-bound consent,
explicit denial, client registration and revocation. Core's coordinated suite
covers real workers, discovery, proxy authority and optional-provider outages;
the fixture script exercises an installed app through real FastMCP OAuth.
