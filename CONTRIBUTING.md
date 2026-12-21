# Contributing

Open an issue describing the behaviour you want to change, with fictional or redacted examples.
Keep changes focused and include tests for changed decision or issue behaviour.

```bash
python -m pip install -r requirements-lint.txt
python -m pytest -q
ruff check .
ruff format --check .
mypy
python docs/check/check_docs.py
zola --root docs build
```

The action uses Python 3.10 or later, the standard library and the GitHub CLI. The documentation
includes the [architecture](https://luisdza.github.io/recheck-ignores/architecture/) and
[style guide](https://luisdza.github.io/recheck-ignores/style/).

For vulnerabilities, use the [security policy](SECURITY.md).
