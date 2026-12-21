#  test_nfa.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""The Thompson-NFA matcher: syntax errors, caps, semantics, differential check against `re` (oracle only)."""

from __future__ import annotations

import random
import re
import time

import pytest

from mcp_youtube_transcript.nfa import MAX_DFA_KEY_INTS, MAX_DFA_STATES, MAX_PATTERN_CHARS, MAX_STATES, compile_pattern
from mcp_youtube_transcript.validate import InvalidInputError


def search(pattern: str, text: str) -> bool:
    return compile_pattern(pattern).search(text)


# --- adversarial inputs finish fast ----------------------------------------------------------------------------


def _groups(alts: str, n: int) -> str:
    return r"\w*" + f"(?:{alts})" * n + "a?" * 6 + r"\w*!"


@pytest.mark.parametrize(
    "pattern",
    [
        _groups("a|aa", 4),
        _groups("a|aa|aaa|aaaa|aaaaa", 4),
        "(a+)+$",
        "(a|a)*b",
        "(a*)*b",
        r"(\w+\s?)*!",
    ],
)
def test_adversarial_linear_time(pattern: str) -> None:
    nfa = compile_pattern(pattern)
    for text in ("a" * 150, "a " * 75):
        started = time.perf_counter()
        nfa.search(text)
        assert time.perf_counter() - started < 0.5


def test_adversarial_results_are_correct() -> None:
    assert not search(_groups("a|aa", 4), "a" * 150)
    assert search(_groups("a|aa", 4), "a" * 20 + "!")
    assert not search("(a|a)*b", "a" * 150)
    assert search("(a+)+$", "a" * 150)


# --- rejections ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "message"),
    [
        ("a{51}", "regex: repeat bound exceeds 50"),
        ("a{1,51}", "regex: repeat bound exceeds 50"),
        ("a{0,50}" * 30, "regex: pattern exceeds 200 characters"),
        ("x" * 201, "regex: pattern exceeds 200 characters"),
        ("(" * 1, "regex: unbalanced '(' or '[' at position 0"),
        ("ab(c", "regex: unbalanced '(' or '[' at position 2"),
        ("[abc", "regex: unbalanced '(' or '[' at position 0"),
        ("a)", "regex: unbalanced '(' or '[' at position 1"),
        ("((a{50}){50}){50}", f"regex: pattern too complex (NFA > {MAX_STATES} states)"),
        ("(?:a{50}){50}", f"regex: pattern too complex (NFA > {MAX_STATES} states)"),
    ],
)
def test_rejections_have_specific_messages(pattern: str, message: str) -> None:
    with pytest.raises(InvalidInputError) as info:
        compile_pattern(pattern)
    assert str(info.value) == message


@pytest.mark.parametrize(
    "pattern",
    [
        "*a",
        "a**",
        "a*+",
        "a{2}{3}",
        "a{,3}",
        "a{3,2}",
        "a{x}",
        "a{",
        "\\",
        "\\n",
        "\\1",
        "[]",
        "[^]",
        "[a-\\d]",
        "[z-a]",
        "^*",
        "\\b+",
        "a}",
        "a]",
        "(?P<n>a)",
        "(?>a)",
        "(?a)",
        "[[a]",
        "\\B",
        "\\A",
    ],
)
def test_other_unsupported_syntax(pattern: str) -> None:
    with pytest.raises(InvalidInputError, match="unsupported construct|unbalanced"):
        compile_pattern(pattern)


def test_state_cap_boundary() -> None:
    assert compile_pattern("a{50}" * 2).states <= MAX_STATES
    with pytest.raises(InvalidInputError, match=f"NFA > {MAX_STATES} states"):
        compile_pattern("(?:a{50}){50}")


# --- semantics -------------------------------------------------------------------------------------------------


def test_word_boundary() -> None:
    assert search(r"\bcat\b", "the cat sat")
    assert not search(r"\bcat\b", "concat")
    assert search(r"\bcat\b", "cat")
    assert not search(r"\bcat\b", "cats")
    assert search(r"\bcat\b", "a-cat.")


def test_anchors_and_optionals() -> None:
    assert search("^intro", "Intro to things")
    assert not search("^intro", "an intro")
    assert search("end$", "the END")
    assert not search("end$", "the end.")
    assert search("colou?r", "colour")
    assert search("colou?r", "color")
    assert not search("colou?r", "colouur")


def test_case_insensitive_literals_classes_and_ranges() -> None:
    assert search("HeLLo", "say hello")
    assert search("[a-c]+x", "ABX")
    assert search("[A-C]x", "bx")
    assert not search("[^a-c]", "ABC")
    assert search(r"\w+", "É")  # unicode word char


def test_classes_and_dot() -> None:
    assert search(r"\d{3}", "a123") and not search(r"\d{3}", "a12")
    assert search(r"\D\s\S", "a b") and search(r"\W", "a b")
    assert search("a.c", "abc") and not search("a.c", "ac")
    assert search(r"a\.c", "a.c") and not search(r"a\.c", "abc")
    assert search(r"\(x\)", "(x)") and search(r"a\/b\-c", "a/b-c")
    assert search("[a\\]b]", "]") and search("[a-]", "-")


def test_groups_alternation_and_bounds() -> None:
    assert search("(?:ab){2}c", "ababc") and not search("(?:ab){2}c", "abc")
    assert search("^(a|b){2,3}$", "aba") and not search("^(a|b){2,3}$", "abab")
    assert search("a{2,}", "caaa") and not search("a{2,}", "ca")
    assert search("x{0}y", "y") and search("a|", "zzz")
    assert search("a{1,2}?b", "aab")  # lazy marker accepted
    assert search("foo|bar", "a bar") and not search("foo|bar", "baz")
    assert search(r"https?://\S+", "go http://x.y/z")


def test_casefold_expansion() -> None:
    assert search("stra\u00dfe", "STRASSE")


# --- differential against `re` (oracle only) ---------------------------------------------------------------------

_ATOMS = [
    "a",
    "b",
    "A",
    " ",
    "_",
    "1",
    ".",
    r"\d",
    r"\w",
    r"\s",
    r"\D",
    r"\W",
    r"\S",
    "[ab]",
    "[^a_]",
    "[a-b1]",
    "[\\w ]",
]
_QUANTS = ["", "", "", "*", "+", "?", "{2}", "{1,2}", "{0,2}", "{1,}", "*?", "+?", "??", "{1,2}?"]
_ASSERTS = ["^", "$", r"\b"]


def _gen(rng: random.Random, depth: int) -> str:
    def piece() -> str:
        roll = rng.random()
        if roll < 0.12:
            return rng.choice(_ASSERTS)
        if roll < 0.35 and depth > 0:
            inner = _gen(rng, depth - 1)
            return rng.choice(["(", "(?:"]) + inner + ")" + rng.choice(_QUANTS)
        return rng.choice(_ATOMS) + rng.choice(_QUANTS)

    def branch() -> str:
        return "".join(piece() for _ in range(rng.randint(1, 4)))

    return "|".join(branch() for _ in range(rng.choice([1, 1, 1, 2, 3])))


def test_differential_against_re() -> None:
    rng = random.Random(20260514)
    alphabet = "abAB _1"
    checked = 0
    while checked < 400:
        pattern = _gen(rng, 2)
        if len(pattern) > MAX_PATTERN_CHARS:
            continue
        try:
            oracle = re.compile(pattern, re.IGNORECASE)
        except re.error:
            continue
        try:
            nfa = compile_pattern(pattern)
        except InvalidInputError:  # over the state cap: covered by the rejection tests
            continue
        for _ in range(12):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
            expected = oracle.search(text) is not None
            assert nfa.search(text) == expected, (pattern, text)
            assert nfa.search_nfa(text) == expected, (pattern, text)
        checked += 1


# --- cost at the state cap ---------------------------------------------------------------------------------------


WORST = "(?:a?){50}" * 19 + "z"  # 191 chars, ~1900 states (near the cap); every state stays live on "aaa..."


def test_max_size_pattern_over_500_segments_fits_the_search_budget(capsys: pytest.CaptureFixture[str]) -> None:
    """A pattern near the state cap run over 500 segments of 150 chars must finish within the 2 s budget."""
    nfa = compile_pattern(WORST)
    assert nfa.states > MAX_STATES * 0.9, nfa.states
    segments = ["a" * 150 if i % 2 else "ab " * 50 for i in range(500)]
    started = time.perf_counter()
    for segment in segments:
        nfa.search(segment)
    elapsed = time.perf_counter() - started
    with capsys.disabled():
        print(f"\nstates={nfa.states} 500x150 chars: {elapsed:.3f}s")
    assert elapsed < 1.0  # 2x margin under the 2 s search budget


def test_dfa_cache_thrash_forces_clears_and_stays_correct(capsys: pytest.CaptureFixture[str]) -> None:
    """`(a|b)*a(a|b){12}c` over random a/b text needs ~2^13 DFA states: the cache is cleared repeatedly."""
    pattern = "(?:a|b)*a(?:a|b){12}c"
    nfa = compile_pattern(pattern)
    rng = random.Random(7)
    segments = ["".join(rng.choice("aaabbbbc" if i % 50 == 0 else "ab") for _ in range(150)) for i in range(500)]
    oracle = re.compile(pattern, re.IGNORECASE)
    started = time.perf_counter()
    got = [nfa.search(s) for s in segments]
    elapsed = time.perf_counter() - started
    with capsys.disabled():
        print(f"\nthrash nfa_states={nfa.states} clears={nfa.cache_clears} 500x150: {elapsed:.3f}s")
    assert nfa.cache_clears >= 2 and len(nfa._dfa) <= MAX_DFA_STATES
    assert got == [oracle.search(s) is not None for s in segments]
    assert any(got)
    assert elapsed < 1.0


def test_dfa_matches_plain_nfa_on_edge_contexts() -> None:
    for pattern, text in [(r"\bcat\b", "a cat"), ("^a|b$", "xb"), (r"a\b", "a"), (r"\b", ""), ("$", ""), (r"\Bx", "x")][
        :5
    ]:
        nfa = compile_pattern(pattern)
        assert nfa.search(text) == nfa.search_nfa(text)


# --- nesting depth, fuzzing, memory -------------------------------------------------------------------------------


@pytest.mark.parametrize("pattern", ["(" * 199, "(?:" * 66, "(" * 33 + ")" * 33, "(?:" * 33 + "a" + ")" * 33])
def test_nesting_over_32_is_rejected_cleanly(pattern: str) -> None:
    with pytest.raises(InvalidInputError, match=r"^regex: nesting too deep \(max 32\)$"):
        compile_pattern(pattern)


def test_nesting_at_32_is_accepted_and_works() -> None:
    assert search("(" * 32 + "a" + ")" * 32, "xAx")
    assert search("(?:" * 32 + "a" + ")" * 32, "xAx")
    assert search("(a)" * 32, "a" * 32)
    deep33 = "(" * 33 + "a" + ")" * 33
    with pytest.raises(InvalidInputError, match="nesting too deep"):
        compile_pattern(deep33)


def test_only_invalid_input_error_escapes_on_fuzzed_patterns() -> None:
    rng = random.Random(99)
    alphabet = list("ab(()):?|*+{}[]^$.\\-,0123456789 dwsbDWSB/")
    for _ in range(3000):
        pattern = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 200)))
        try:
            nfa = compile_pattern(pattern)
        except InvalidInputError:
            continue
        assert nfa.search("ab 1_") == nfa.search_nfa("ab 1_")
    for pattern in ["(" * 199, ")" * 199, "[" * 199, "(?:" * 66, "(|" * 99, "(a|" * 66, "\\" * 199, "{" * 199]:
        try:
            compile_pattern(pattern)
        except InvalidInputError:
            pass


def test_dfa_cache_memory_is_bounded() -> None:
    """`.*a(?:.{0,50}){19}!` has ~950-state keys: the byte-size bound keeps the cache's peak memory modest."""
    import tracemalloc

    pattern = ".*a(?:.{0,50}){19}!"
    nfa = compile_pattern(pattern)
    rng = random.Random(5)
    segments = ["".join(rng.choice("ab") for _ in range(150)) for _ in range(60)]
    tracemalloc.start()
    try:
        for seg in segments:
            nfa.search(seg)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f"\nmemory peak={peak / 1e6:.1f} MB states={nfa.states} clears={nfa.cache_clears}")
    assert peak < PEAK_BYTES_LIMIT
    assert nfa._cache_ints <= MAX_DFA_KEY_INTS + MAX_STATES


PEAK_BYTES_LIMIT = 25_000_000  # measured ~10 MB; the unbounded cache reached ~225 MB
