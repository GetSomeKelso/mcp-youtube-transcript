# Lessons

_Append one concrete rule per correction from the maintainer._
- Push each committed, inspected phase to the fork (`origin` = GetSomeKelso/mcp-youtube-transcript) right after committing; never push to `upstream`, never force-push.
- Forbidden-patterns checker (`~/.claude/crew/tools/forbidden_patterns_check.py`) does NOT split comma-separated `--paths`; pass one `--paths` per file. Comma lists silently scan nothing (found in P6; P1–P5 "rc 0" scans were vacuous).
