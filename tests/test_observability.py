"""The case study must still open if the reader and monitoring stack are down."""

import struct
from html.parser import HTMLParser

from fastapi.testclient import TestClient

from sshwatch import api


class Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.files = {}

    def handle_starttag(self, tag, attrs):
        info = dict(attrs)
        url = info.get("href" if tag == "link" else "src")
        if url and info.get("rel") != "alternate":
            self.files[url] = info


def test_case_study_is_static_and_linked(monkeypatch):
    monkeypatch.setattr(api, "DB", "file:missing.db?mode=ro")
    client = TestClient(api.app)
    path = "/observability"
    for start in ("/", "/docs"):
        assert f'href="{path}"' in client.get(start).text

    page = client.get(path)
    assert page.status_code == client.head(path).status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert path not in client.get("/openapi.json").json()["paths"]
    assets = Assets()
    assets.feed(page.text)
    captures = set()
    for url, attrs in assets.files.items():
        assert url.startswith("/console/")
        response = client.get(url)
        assert response.status_code == 200
        if url.endswith(".png"):
            captures.add(url.rsplit("/", 1)[1])
            assert attrs["alt"]
            assert response.headers["content-type"] == "image/png"
            # The browser can reserve the right space before each image loads.
            assert struct.unpack(">II", response.content[16:24]) == (
                int(attrs["width"]),
                int(attrs["height"]),
            )
    assert captures == {"reader.png", "api.png", "trace.png", "prometheus.png", "search.png"}


def test_case_study_download():
    client = TestClient(api.app)
    url = "/observability.pdf"
    assert f'href="{url}"' in client.get("/observability").text
    assert url not in client.get("/openapi.json").json()["paths"]
    head = client.head(url)
    assert head.status_code == 200 and not head.content
    assert head.headers["content-type"] == "application/pdf"
    assert "SSHWatch-Case-Study.pdf" in head.headers["content-disposition"]
    # PDF viewers often fetch only the header or the last page first.
    part = client.get(url, headers={"Range": "bytes=0-4"})
    assert part.status_code == 206
    assert part.content == b"%PDF-"
