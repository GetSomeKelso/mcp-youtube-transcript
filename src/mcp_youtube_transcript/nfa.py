#  nfa.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Thompson-NFA matcher for `search_transcript` regex mode (spec: P5 NFA design, approved).

The user's pattern is never handed to `re`. A small recursive-descent parser accepts a fixed grammar, the pattern is
compiled to an NFA and simulated with a state set, so matching costs O(states * len(text)) whatever the pattern.

Grammar (always case-insensitive; groups never capture):
    alt     := cat ('|' cat)*
    cat     := piece*
    piece   := atom quantifier?        (assertions `^ $ \\b` take no quantifier)
    atom    := literal | '.' | class-escape | '[' ... ']' | '(' alt ')' | '(?:' alt ')'
    quant   := ('*' | '+' | '?' | '{m}' | '{m,}' | '{m,n}') '?'?     (m <= n <= 50; a lazy '?' is accepted, ignored)
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from .validate import InvalidInputError

MAX_PATTERN_CHARS: Final = 200
MAX_REPEAT: Final = 50
MAX_STATES: Final = 2000
MAX_NESTING: Final = 32
MAX_DFA_KEY_INTS: Final = 250_000  # summed size of the cached states' NFA-state sets (memory bound)
MAX_DFA_STATES: Final = 4096  # per compiled pattern; the cache is cleared on overflow (RE2 style)

_SUPPORTED: Final = "literals . [] \\d\\w\\s\\b ^ $ () (?:) | * + ? {m,n}"
_ESCAPED_LITERALS: Final = frozenset(".\\()[]|*+?{}^$-/")
_CLASS_ESCAPES: Final = frozenset("dwsDWS")
_SPECIAL: Final = frozenset("\\()[]|*+?{}^$.")

# state kinds
_CHAR, _SPLIT, _ASSERT, _MATCH = 0, 1, 2, 3
# assertion kinds
_BOL, _EOL, _WORDB = 0, 1, 2

_Pred = Callable[[str], bool]
_Key = tuple[frozenset[int], bool, bool]  # (pending NFA states, previous char is a word char, at start)


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _class_pred(name: str) -> _Pred:
    base: _Pred = {"d": str.isdecimal, "w": _is_word, "s": str.isspace}[name.lower()]
    if name.isupper():
        return lambda ch: not base(ch)
    return base


def _variants(ch: str) -> tuple[str, ...]:
    up = ch.upper()
    return (ch, up) if len(up) == 1 and up != ch else (ch,)


# AST: ("lit", Pred) | ("cat", [node]) | ("alt", [node]) | ("rep", node, lo, hi|None) | ("assert", kind)
_Node = tuple  # type: ignore[type-arg]


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.p = pattern
        self.i = 0
        self.depth = 0

    def unsupported(self, tok: str, at: int) -> InvalidInputError:
        shown = tok.encode("unicode_escape").decode("ascii")
        return InvalidInputError(f"regex: unsupported construct '{shown}' at position {at}; supported: {_SUPPORTED}")

    def unbalanced(self, at: int) -> InvalidInputError:
        return InvalidInputError(f"regex: unbalanced '(' or '[' at position {at}")

    def parse(self) -> _Node:
        node = self.alt()
        if self.i < len(self.p):  # only a stray ')' stops alt() at top level
            raise self.unbalanced(self.i)
        return node

    def alt(self) -> _Node:
        branches = [self.cat()]
        while self.i < len(self.p) and self.p[self.i] == "|":
            self.i += 1
            branches.append(self.cat())
        return branches[0] if len(branches) == 1 else ("alt", branches)

    def cat(self) -> _Node:
        parts: list[_Node] = []
        while self.i < len(self.p) and self.p[self.i] not in "|)":
            parts.append(self.piece())
        return ("cat", parts)

    def piece(self) -> _Node:
        atom = self.atom()
        if self.i < len(self.p) and self.p[self.i] in "*+?{":
            if atom[0] == "assert":
                raise self.unsupported(self.p[self.i], self.i)
            atom = self.quantifier(atom)
            if self.i < len(self.p) and self.p[self.i] in "*+?{":  # `a**`, `a*+`, `a{2}{3}`: possessive / stacked
                raise self.unsupported(self.p[self.i], self.i)
        return atom

    def quantifier(self, atom: _Node) -> _Node:
        at = self.i
        ch = self.p[at]
        self.i += 1
        if ch == "*":
            lo, hi = 0, None
        elif ch == "+":
            lo, hi = 1, None
        elif ch == "?":
            lo, hi = 0, 1
        else:
            lo, hi = self.bounds(at)
        if self.i < len(self.p) and self.p[self.i] == "?":  # lazy marker: same language for a search predicate
            self.i += 1
        return ("rep", atom, lo, hi)

    def bounds(self, at: int) -> tuple[int, int | None]:
        close = self.p.find("}", at)
        body = self.p[at + 1 : close] if close != -1 else ""
        lo_s, comma, hi_s = body.partition(",")
        if (
            close == -1
            or not lo_s.isascii()
            or not lo_s.isdigit()
            or (hi_s and not (hi_s.isascii() and hi_s.isdigit()))
        ):
            raise self.unsupported("{", at)
        lo = int(lo_s)
        hi: int | None = int(hi_s) if hi_s else (None if comma else lo)
        if lo > MAX_REPEAT or (hi is not None and hi > MAX_REPEAT):
            raise InvalidInputError(f"regex: repeat bound exceeds {MAX_REPEAT}")
        if hi is not None and lo > hi:
            raise self.unsupported("{", at)
        self.i = close + 1
        return lo, hi

    def atom(self) -> _Node:
        p, at = self.p, self.i
        ch = p[at]
        if ch == "(":
            return self.group()
        if ch == "[":
            return self.char_class()
        if ch == ".":
            self.i += 1
            return ("lit", lambda c: c != "\n")
        if ch == "^":
            self.i += 1
            return ("assert", _BOL)
        if ch == "$":
            self.i += 1
            return ("assert", _EOL)
        if ch == "\\":
            return self.escape()
        if ch in "*+?{}]":
            raise self.unsupported(ch, at)
        self.i += 1
        return self.literal(ch)

    def literal(self, ch: str) -> _Node:
        folded = ch.casefold()  # may be several characters ("ß" -> "ss"): match them in sequence
        if len(folded) == 1:
            return ("lit", folded.__eq__)
        return ("cat", [("lit", c.__eq__) for c in folded])

    def escape(self) -> _Node:
        p, at = self.p, self.i
        if at + 1 >= len(p):
            raise self.unsupported("\\", at)
        ch = p[at + 1]
        self.i += 2
        if ch == "b":
            return ("assert", _WORDB)
        if ch in _CLASS_ESCAPES:
            return ("lit", _class_pred(ch))
        if ch in _ESCAPED_LITERALS:
            return self.literal(ch)
        raise self.unsupported(p[at : at + 2], at)

    def group(self) -> _Node:
        p, at = self.p, self.i
        if self.depth >= MAX_NESTING:
            raise InvalidInputError(f"regex: nesting too deep (max {MAX_NESTING})")
        self.i += 1
        if p.startswith("?", self.i):
            if not p.startswith("?:", self.i):
                raise self.unsupported(p[at : at + 3], at)
            self.i += 2
        self.depth += 1
        inner = self.alt()
        self.depth -= 1
        if self.i >= len(p) or p[self.i] != ")":
            raise self.unbalanced(at)
        self.i += 1
        return inner

    def char_class(self) -> _Node:
        p, at = self.p, self.i
        self.i += 1
        negate = p.startswith("^", self.i)
        if negate:
            self.i += 1
        if p.startswith("]", self.i):  # `[]` / `[^]`: ambiguous across engines, so not supported
            raise self.unsupported(p[at : self.i + 1], at)
        ranges: list[tuple[str, str]] = []
        escapes: list[_Pred] = []
        while True:
            if self.i >= len(p):
                raise self.unbalanced(at)
            ch = p[self.i]
            if ch == "]":
                self.i += 1
                break
            if ch == "[":
                raise self.unsupported(ch, self.i)
            if ch == "\\" and self.i + 1 < len(p) and p[self.i + 1] in _CLASS_ESCAPES:
                escapes.append(_class_pred(p[self.i + 1]))
                self.i += 2
                continue
            lo = self.class_char()
            if p.startswith("-", self.i) and self.i + 1 < len(p) and p[self.i + 1] != "]":
                dash = self.i
                self.i += 1
                if p[self.i] == "\\" and self.i + 1 < len(p) and p[self.i + 1] in _CLASS_ESCAPES:
                    raise self.unsupported(p[self.i : self.i + 2], self.i)
                hi = self.class_char()
                if lo > hi:
                    raise self.unsupported("-", dash)
                ranges.append((lo, hi))
            else:
                ranges.append((lo, lo))
        frozen = tuple(ranges)
        eps = tuple(escapes)

        def pred(c: str) -> bool:
            hit = any(lo <= v <= hi for v in _variants(c) for lo, hi in frozen) or any(e(c) for e in eps)
            return hit != negate

        return ("lit", pred)

    def class_char(self) -> str:
        p, at = self.p, self.i
        ch = p[at]
        if ch == "\\":
            if at + 1 < len(p) and p[at + 1] in _ESCAPED_LITERALS:
                self.i += 2
                return p[at + 1]
            raise self.unsupported(p[at : at + 2], at)
        self.i += 1
        return ch


class Nfa:
    """A compiled pattern. `search(text)` is True when the pattern matches anywhere in `text`."""

    def __init__(self, pattern: str) -> None:
        if len(pattern) > MAX_PATTERN_CHARS:
            raise InvalidInputError(f"regex: pattern exceeds {MAX_PATTERN_CHARS} characters")
        tree = _Parser(pattern).parse()
        self._kind: list[int] = []
        self._pred: list[_Pred | None] = []
        self._out: list[int] = []
        self._alt: list[int] = []  # SPLIT second branch / ASSERT kind
        match = self._new(_MATCH)
        self._start = self._compile(tree, match)
        self._dfa: dict[_Key, _D] = {}
        self.cache_clears = 0
        self._cache_ints = 0

    def _new(self, kind: int, pred: _Pred | None = None, out: int = -1, alt: int = -1) -> int:
        if len(self._kind) >= MAX_STATES:
            raise InvalidInputError(f"regex: pattern too complex (NFA > {MAX_STATES} states)")
        self._kind.append(kind)
        self._pred.append(pred)
        self._out.append(out)
        self._alt.append(alt)
        return len(self._kind) - 1

    def _compile(self, node: _Node, nxt: int) -> int:
        """Emit `node` so that it continues into state `nxt`; return its entry state."""
        op = node[0]
        if op == "lit":
            return self._new(_CHAR, node[1], nxt)
        if op == "assert":
            return self._new(_ASSERT, None, nxt, node[1])
        if op == "cat":
            for child in reversed(node[1]):
                nxt = self._compile(child, nxt)
            return nxt
        if op == "alt":
            entries = [self._compile(child, nxt) for child in node[1]]
            entry = entries[-1]
            for other in reversed(entries[:-1]):
                entry = self._new(_SPLIT, None, other, entry)
            return entry
        _, body, lo, hi = node
        cur = nxt
        if hi is None:
            loop = self._new(_SPLIT, None, -1, nxt)
            self._out[loop] = self._compile(body, loop)
            cur = loop
        else:
            for _ in range(hi - lo):
                cur = self._new(_SPLIT, None, self._compile(body, cur), nxt)
        for _ in range(lo):
            cur = self._compile(body, cur)
        return cur

    @property
    def states(self) -> int:
        return len(self._kind)

    @staticmethod
    def _holds(kind: int, pos: int, text: str) -> bool:
        if kind == _BOL:
            return pos == 0
        if kind == _EOL:
            return pos == len(text)
        before = pos > 0 and _is_word(text[pos - 1])
        after = pos < len(text) and _is_word(text[pos])
        return before != after

    def search_nfa(self, text: str) -> bool:
        """Plain NFA simulation (no caching): O(states * len(text)); kept as the differential oracle for `search`."""
        text = text.casefold()
        kind, pred, out, alt = self._kind, self._pred, self._out, self._alt
        n = len(text)
        stamp = [-1] * len(kind)  # stamp[s] == pos: s is already in this position's closure
        pending: list[int] = []
        for pos in range(n + 1):
            stack = [self._start, *pending]
            chars: list[int] = []
            while stack:
                s = stack.pop()
                if stamp[s] == pos:
                    continue
                stamp[s] = pos
                k = kind[s]
                if k == _CHAR:
                    chars.append(s)
                elif k == _SPLIT:
                    stack.append(alt[s])
                    stack.append(out[s])
                elif k == _ASSERT:
                    if self._holds(alt[s], pos, text):
                        stack.append(out[s])
                else:
                    return True
            if pos == n:
                return False
            ch = text[pos]
            pending = [out[s] for s in chars if pred[s](ch)]  # type: ignore[misc]
        return False

    def _dfa_state(self, key: _Key) -> _D:
        d = self._dfa.get(key)
        if d is None:
            size = len(key[0])
            if len(self._dfa) >= MAX_DFA_STATES or self._cache_ints + size > MAX_DFA_KEY_INTS:
                self.cache_clears += 1
                for old in self._dfa.values():
                    old.trans.clear()  # break the state<->state reference cycles so memory is freed at once
                self._dfa.clear()  # bounded memory; work stays linear (a miss costs one NFA step)
                self._cache_ints = 0
            self._cache_ints += size
            d = self._dfa[key] = _D(key)
        return d

    def _closure_at(
        self, seeds: list[int], prev_word: bool, at_start: bool, next_ch: str | None
    ) -> tuple[list[int], bool]:
        """Epsilon-closure given the context (previous char word?, at start?, next char or None at end)."""
        kind, out, alt = self._kind, self._out, self._alt
        before = prev_word
        after = next_ch is not None and _is_word(next_ch)
        seen: set[int] = set()
        chars: list[int] = []
        stack = seeds
        while stack:
            s = stack.pop()
            if s in seen:
                continue
            seen.add(s)
            k = kind[s]
            if k == _CHAR:
                chars.append(s)
            elif k == _SPLIT:
                stack.append(alt[s])
                stack.append(out[s])
            elif k == _ASSERT:
                a = alt[s]
                if (a == _BOL and at_start) or (a == _EOL and next_ch is None) or (a == _WORDB and before != after):
                    stack.append(out[s])
            else:
                return chars, True
        return chars, False

    def _step(self, d: _D, ch: str) -> _D | None:
        pending, prev_word, at_start = d.key
        chars, accepted = self._closure_at([self._start, *pending], prev_word, at_start, ch)
        if accepted:
            d.trans[ch] = None
            return None
        pred, out = self._pred, self._out
        key = (frozenset(out[s] for s in chars if pred[s](ch)), _is_word(ch), False)  # type: ignore[misc]
        nxt = self._dfa_state(key)
        d.trans[ch] = nxt
        return nxt

    def search(self, text: str) -> bool:
        """Case-insensitive unanchored search through a lazily built, bounded DFA cache (same result as search_nfa)."""
        d = self._dfa_state((frozenset(), False, True))
        for ch in text.casefold():
            try:
                nxt = d.trans[ch]
            except KeyError:
                nxt = self._step(d, ch)
            if nxt is None:
                return True
            d = nxt
        if d.final is None:
            pending, prev_word, at_start = d.key
            d.final = self._closure_at([self._start, *pending], prev_word, at_start, None)[1]
        return d.final


class _D:
    """One lazy-DFA state: the pending NFA states plus the context the assertions need at the current position."""

    __slots__ = ("final", "key", "trans")

    def __init__(self, key: _Key) -> None:
        self.key = key
        self.trans: dict[str, _D | None] = {}  # char -> next state; None means "accepted"
        self.final: bool | None = None


def compile_pattern(pattern: str) -> Nfa:
    """Parse and compile `pattern`; raises `InvalidInputError` for anything outside the supported grammar."""
    return Nfa(pattern)
