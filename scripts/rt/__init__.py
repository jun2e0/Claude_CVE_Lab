"""rt — WordPress plugin/theme vulnerability research toolkit.

Engines:
  1. scanner.py        custom taint-flow scanner (MAIN)
  2. semgrep_engine.py Semgrep AST/taint cross-check (SECONDARY)
  3. verifier.py       cross-verification + dynamic PoC (CONFIRMATION)

All results (success AND failure) persist to knowledge/*.json for learning.
Local Docker research only. No live third-party targets. See CLAUDE.md.
"""

__version__ = "0.1.0"
