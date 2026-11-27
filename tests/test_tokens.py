from mailhdr._tokens import extract_comments, strip_comments, unfold


def test_unfold_keeps_following_whitespace():
    assert unfold("Wed,\n 11 Nov\r\n\t2026") == "Wed, 11 Nov\t2026"


def test_strip_comments_nested():
    value = "relay.example.org (relay.example.org [198.51.100.9]) (using TLSv1.3 (256/256 bits))"
    assert strip_comments(value) == "relay.example.org"


def test_extract_comments_keeps_nested_text():
    value = "a (b (c) d) e (f)"
    assert extract_comments(value) == ["b (c) d", "f"]


def test_quoted_pair_and_quoted_string():
    assert extract_comments(r"x (a \) b) y") == [r"a \) b"]
    assert extract_comments('"not (a comment)" (real)') == ["real"]


def test_unclosed_comment_runs_to_end():
    assert extract_comments("host (unclosed [203.0.113.31]") == ["unclosed [203.0.113.31]"]
    assert strip_comments("host (unclosed [203.0.113.31]") == "host"
