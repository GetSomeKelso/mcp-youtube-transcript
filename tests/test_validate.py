#  test_validate.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_youtube_transcript.validate import InvalidInputError, canonical_url, parse_video_id, validate_lang

VID = "dQw4w9WgXcQ"
ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")


@pytest.mark.parametrize(
    "url",
    [
        f"https://www.youtube.com/watch?v={VID}",
        f"https://youtube.com/watch?v={VID}&t=42s",
        f"https://m.youtube.com/watch?v={VID}",
        f"https://music.youtube.com/watch?v={VID}&list=RD",
        f"https://youtu.be/{VID}?si=abc",
        f"https://www.youtube-nocookie.com/embed/{VID}",
        f"https://www.youtube.com/shorts/{VID}",
        f"https://www.youtube.com/live/{VID}",
        f"https://www.youtube.com/v/{VID}",
        f"https://www.youtube.com/shorts/{VID}/",
        f"HTTPS://WWW.YOUTUBE.COM/watch?v={VID}",
        f"http://www.youtube.com/watch?v={VID}",
        VID,
        f"https://www.youtube.com:443/watch?v={VID}",
        f"http://www.youtube.com:80/watch?v={VID}",
        # Fragment is never sent to the server and is ignored (documented decision).
        f"https://www.youtube.com/watch?v={VID}#frag%0a",
    ],
)
def test_parse_video_id_accepts(url: str) -> None:
    assert parse_video_id(url) == VID


BASE = f"https://www.youtube.com/watch?v={VID}"


@pytest.mark.parametrize(
    "url",
    [
        f"https://youtube.com@evil.com/watch?v={VID}",
        f"https://evil.com@youtube.com/watch?v={VID}",
        f"https://youtube.com\uff20evil.com/watch?v={VID}",
        f"https://youtube\uff0ecom/watch?v={VID}",
        f"https://youtube.com\\@evil.com/watch?v={VID}",
        f"https://evil.com%23.youtube.com/watch?v={VID}",
        f"https://evil.com/%3Fv={VID}",
        f"https://youtube.com.evil.example/watch?v={VID}",
        f"https://www.y\u03bfutube.com/watch?v={VID}",
        f"https://xn--yutube-wqf.com/watch?v={VID}",
        "https://youtu.be/dQw4w9WgXc",
        f"{BASE}AB",
        BASE + "&x=" + "A" * 10000,
        f"javascript:alert(1)//youtube.com/watch?v={VID}",
        f"file:///etc/passwd?v={VID}",
        f"ytsearch:{VID}",
        f"http://169.254.169.254/latest/meta-data?v={VID}",
        f"https://www.youtube.com:8443/watch?v={VID}",
        f"https://www.youtube.com./watch?v={VID}",
        f"https://youtu.be/{VID}/extra",
        f"{BASE}&v=AAAAAAAAAAA",
        "https://www.youtube.com/watch?v=dQw4w9WgXc%51",
        "",
        "dQw4w9WgXc!",
        "https://www.youtube.com/watch",
        "https://www.youtube.com/live",
        f"https://www.youtube.com/watch?vv={VID}",
        f"https://www.youtube.com/shorts/{VID}/extra",
        # Old _parse_video_id accepted these (U09/U16/U23/U25-style): userinfo host, non-YouTube host, etc.
        f"https://evil.com/shorts/{VID}",
        f"https://evil.com/watch?v={VID}",
        f"https://youtu.be.evil.com/{VID}",
        f"https://www.youtube.com/embed/{VID}\nx",
        f"https://www.youtube.com/watch?v={VID}\n",
    ],
)
def test_parse_video_id_rejects(url: str) -> None:
    with pytest.raises(InvalidInputError):
        parse_video_id(url)


def test_invalid_input_error_is_value_error() -> None:
    assert issubclass(InvalidInputError, ValueError)


def test_error_message_does_not_echo_long_input() -> None:
    with pytest.raises(InvalidInputError) as exc:
        parse_video_id("x" * 5000)
    assert len(str(exc.value)) < 300


@given(st.text())
def test_property_never_returns_bad_id(s: str) -> None:
    try:
        out = parse_video_id(s)
    except ValueError:
        return
    assert ID_RE.fullmatch(out)


@given(st.from_regex(r"[A-Za-z0-9_-]{11}", fullmatch=True))
def test_property_canonical_round_trip(vid: str) -> None:
    assert parse_video_id(canonical_url(vid)) == vid


def test_canonical_url_shape() -> None:
    assert canonical_url(VID) == f"https://www.youtube.com/watch?v={VID}"


def test_canonical_url_rejects_bad_id() -> None:
    with pytest.raises(InvalidInputError):
        canonical_url("short")


@pytest.mark.parametrize("lang", ["en", "pt-BR", "zh-Hant", "yue"])
def test_validate_lang_accepts(lang: str) -> None:
    assert validate_lang(lang) == lang


@pytest.mark.parametrize("lang", ["e", "english", "en_US", "en-", "../x", "a" * 36, "en\n", "", "en-" + "a" * 40])
def test_validate_lang_rejects(lang: str) -> None:
    with pytest.raises(InvalidInputError):
        validate_lang(lang)
