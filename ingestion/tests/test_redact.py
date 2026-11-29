from delvecat_ingest.redact import redact


def test_redact_drops_secret_keys_recursively():
    data = {
        "host": "db01",
        "password": "hunter2",
        "username": "svc_account",
        "nested": {"api_key": "x", "ph-auth-token": "y", "port": 5432},
        "list": [{"clientSecret": "z", "name": "ok"}],
        "action.webhook.param.url": "https://hooks.example.com",
    }
    assert redact(data) == {
        "host": "db01",
        "nested": {"port": 5432},
        "list": [{"name": "ok"}],
        "action.webhook.param.url": "https://hooks.example.com",
    }


def test_redact_strips_credentials_in_urls():
    assert redact({"url": "https://user:secret@feeds.example.org/x.csv"}) == {
        "url": "https://feeds.example.org/x.csv"
    }
    assert redact(
        ["ftp://anon@host/f", "mailto-ish user@example.com", "https://ok.example/a@b"]
    ) == ["ftp://host/f", "mailto-ish user@example.com", "https://ok.example/a@b"]


def test_redact_drops_credentials_in_url_query_strings():
    assert redact(
        {
            "url": "https://api.example.com/feed/?username=soc@acme.example&api_key=K-1&type=ip",
            "webhook": "https://hooks.example.com/x?token=abc&channel=soc#top",
            "note": "see https://intel.example/v1?apikey=K-2 and https://ok.example/?q=a&page=2",
            "plain": "a=1&token=2 is not a URL",
        }
    ) == {
        "url": "https://api.example.com/feed/?type=ip",
        "webhook": "https://hooks.example.com/x?channel=soc#top",
        "note": "see https://intel.example/v1 and https://ok.example/?q=a&page=2",
        "plain": "a=1&token=2 is not a URL",
    }
    # Parameters that only look alike stay: a monkey is not a key, an author is not auth.
    assert redact("https://x.example/?monkey=1&author=me&keyword=k") == (
        "https://x.example/?monkey=1&author=me&keyword=k"
    )


def test_redact_leaves_regular_expressions_and_plain_urls_as_they_are():
    # Field extractions and transforms match URLs: their text is not a URL to clean.
    regexes = [
        r'(?<url>\w++://(?<domain>[a-zA-Z0-9\-.:]++)(?:/[^\s"]*)?)',
        r"https?://(?<host>[^/]+)(?<path>/[^?\s]*)\??(?<qs>\S*)",
        r"https://api\.example\.com/\?token=(?<tok>\w+)",
    ]
    assert redact({"REGEX": regexes}) == {"REGEX": regexes}
    # A URL with nothing to leave out keeps its exact text.
    assert redact("https://x.example/a?b=1;c=2&&d") == "https://x.example/a?b=1;c=2&&d"
    assert redact("see https://x.example/? for more") == "see https://x.example/? for more"
