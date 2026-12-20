"""Entry point for ``python -m depaudit``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
