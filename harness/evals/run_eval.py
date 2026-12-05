"""Run an eval scoreboard: ``uv run python evals/run_eval.py peek`` (same as ``sherlog eval``)."""

import sys

from sherlog.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["eval", *(sys.argv[1:] or ["peek"])]))
