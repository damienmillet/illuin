#!/usr/bin/env python3
"""Validate generated documentation links, fragments, navigation, and secret-free examples."""

import argparse
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs" / "site"
OUTPUT = ROOT / "docs" / "public"
SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "API token": re.compile(r"illuin_api_[0-9a-fA-F]{16,}"),
    "bearer token": re.compile(r"Bearer\s+[A-Za-z0-9._~-]{16,}"),
    "URL credentials": re.compile(r"https?://[^\s/<>\"']+:[^\s/<>\"']+@"),
}
SENSITIVE_QUERY_KEYS = {"token", "sig", "signature", "password", "key", "credential"}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.add(attributes["id"])
        for attribute in ("href", "src"):
            if attribute in attributes:
                self.links.append(attributes[attribute])


def parse_page(path: Path) -> PageParser:
    parser = PageParser()
    parser.feed(path.read_text(encoding="utf-8"))
    return parser


def external_url_is_safe(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    query_keys = {part.split("=", 1)[0].lower() for part in parsed.query.split("&") if part}
    return not query_keys.intersection(SENSITIVE_QUERY_KEYS)


def check_external(url: str) -> None:
    curl = shutil.which("curl")
    if curl:
        result = subprocess.run(
            [curl, "-fsSL", "--max-time", "20", "-o", "/dev/null", url],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if result.returncode != 0:
            raise ValueError(result.stderr.strip() or f"curl exited {result.returncode}")
        return
    request = Request(url, headers={"User-Agent": "Illuin-Docs-Link-Check/1"}, method="HEAD")
    try:
        with urlopen(request, timeout=15) as response:
            if response.status >= 400:
                raise ValueError(f"HTTP {response.status}")
    except Exception as error:
        request = Request(url, headers={"User-Agent": "Illuin-Docs-Link-Check/1"})
        with urlopen(request, timeout=15) as response:
            if response.status >= 400:
                raise ValueError(f"HTTP {response.status}") from error


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--external", action="store_true", help="Also request external HTTPS links")
    args = parser.parse_args()
    if not OUTPUT.is_dir():
        raise SystemExit("Missing docs/public; run python3 docs/build.py --clean first")

    nav = json.loads((SITE / "nav.json").read_text(encoding="utf-8"))
    expected = {f"{item['slug']}.html" for item in nav}
    pages = {path.name: parse_page(path) for path in OUTPUT.glob("*.html")}
    errors = []
    if set(pages) != expected:
        errors.append(f"Generated pages differ from navigation: {set(pages) ^ expected}")
    index_links = pages.get("index.html", PageParser()).links
    for target in sorted(expected):
        if target not in index_links:
            errors.append(f"index.html does not link to {target}")

    external = set()
    for name, page in pages.items():
        raw = (OUTPUT / name).read_text(encoding="utf-8")
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(raw):
                errors.append(f"{name}: possible {label} in documentation")
        for link in page.links:
            parsed = urlsplit(link)
            if parsed.scheme or parsed.netloc:
                if not external_url_is_safe(link):
                    errors.append(f"{name}: unsafe external URL {link}")
                else:
                    external.add(link)
                continue
            if parsed.path.startswith("/"):
                errors.append(f"{name}: absolute internal path is not portable: {link}")
                continue
            target_name = parsed.path or name
            target_path = (OUTPUT / target_name).resolve()
            if OUTPUT.resolve() not in target_path.parents or not target_path.is_file():
                errors.append(f"{name}: broken internal link {link}")
                continue
            if parsed.fragment:
                target_page = page if target_name == name else parse_page(target_path)
                if parsed.fragment not in target_page.ids:
                    errors.append(f"{name}: missing fragment #{parsed.fragment} in {target_name}")

    if args.external:
        for url in sorted(external):
            try:
                check_external(url)
                print(f"OK external {url}")
            except Exception as error:
                errors.append(f"External link failed {url}: {error}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        raise SystemExit(1)
    print(f"Validated {len(pages)} pages, internal links/fragments, navigation, and secret-free examples")
    print(f"Validated URL safety for {len(external)} external links (network checking {'enabled' if args.external else 'not requested'})")


if __name__ == "__main__":
    main()
