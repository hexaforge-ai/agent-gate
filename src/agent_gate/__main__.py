"""Allow running via `python3 -m agent_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
