"""Check the built documentation and its local link destinations."""

import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag in ("a", "link") and attrs.get("href"):
            self.hrefs.append(attrs["href"])


def check(root):
    pages = {}
    for file in root.rglob("*.html"):
        url = "/" + file.relative_to(root).as_posix().removesuffix("index.html")
        page = Links()
        page.feed(file.read_text())
        pages[url] = page

    errors = []
    if "/404.html" not in pages:
        errors.append("Missing the Cloudflare Pages error page /404.html")
    expected = {"/"}
    for file in Path("docs").rglob("*.md"):
        expected.add("/" + file.relative_to("docs").with_suffix("").as_posix() + "/")
    for url in sorted(expected - pages.keys()):
        errors.append(f"Missing rendered page {url}")

    for url, page in pages.items():
        for href in page.hrefs:
            dest = urlsplit(urljoin(url, href))
            if dest.scheme or dest.netloc:
                continue
            path = unquote(dest.path)
            target = pages.get(path)
            if target is None and not (root / path.lstrip("/")).is_file():
                errors.append(f"{url}: missing destination {href}")
            elif dest.fragment and target and unquote(dest.fragment) not in target.ids:
                errors.append(f"{url}: missing fragment {href}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(
        f"Verified {len(expected)} Markdown pages and local links across {len(pages)} HTML pages."
    )


if __name__ == "__main__":
    check(Path(sys.argv[1]))
