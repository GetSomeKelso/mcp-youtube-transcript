# Lessons

_Append one concrete rule per correction from the maintainer._
- Push each committed, inspected phase to the fork (`origin` = GetSomeKelso/mcp-youtube-transcript) right after committing; never push to `upstream`, never force-push.
- Forbidden-patterns checker (`~/.claude/crew/tools/forbidden_patterns_check.py`) does NOT split comma-separated `--paths`; pass one `--paths` per file. Comma lists silently scan nothing (found in P6; P1–P5 "rc 0" scans were vacuous).
- Never resolve tool-version drift by downgrading a quality gate (P8: ruff 0.17.6 -> 0.15.8 hid 15 findings). Align to the newer/stricter version and fix the findings, or record an explicit user decision.
