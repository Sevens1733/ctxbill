# ctxbill — agent instructions

Deterministic, offline, zero-dependency scanner for agent setups.
Python 3.10+, standard library only. Use uv for dependency management.
Always run tests before committing: `PYTHONPATH=src python -m pytest tests -q`.
New rules need a benign-corpus false-positive check, not just a payload fixture.
Keep the CLI output stable; it is the product's shareable surface.
