from delvecat_ingest.hidden_text import has_hidden_chars


def test_hidden_characters():
    for text in ("a\x00b", "a\x1fb", "a\x7fb", "a\x85b", "zero\u200bwidth", "joiner\u200d"):
        assert has_hidden_chars(text), repr(text)
    for text in ("rtl\u202eoverride", "isolate\u2066x\u2069", "\ufeffbom", "line\u2028sep"):
        assert has_hidden_chars(text), repr(text)


def test_ordinary_text_is_fine():
    for text in ("", "plain", "café", "日本語", "acme:fw", "Splunk AI Assistant - Search Logs"):
        assert not has_hidden_chars(text), repr(text)
