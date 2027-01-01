#!/usr/bin/env python3
"""Build the versioned Illuin documentation with the Python standard library."""

import argparse
import html
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs" / "site"
OUTPUT = ROOT / "docs" / "public"
SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def load_json(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def navigation():
    version = load_json(SITE / "version.json")
    if version != {"documentation_format": 1, "milestone": "M1", "language": "en"}:
        raise ValueError("Unsupported documentation version metadata")
    items = load_json(SITE / "nav.json")
    if not isinstance(items, list) or not items:
        raise ValueError("Documentation navigation must be a non-empty list")
    slugs = set()
    for item in items:
        if set(item) != {"slug", "title", "file"}:
            raise ValueError(f"Invalid navigation entry: {item!r}")
        slug = item["slug"]
        if not SLUG.fullmatch(slug) or slug in slugs:
            raise ValueError(f"Invalid or duplicate documentation slug: {slug}")
        if item["file"] != f"{slug}.html":
            raise ValueError(f"Navigation file does not match slug: {slug}")
        if not (SITE / "content" / item["file"]).is_file():
            raise FileNotFoundError(f"Missing documentation page: {item['file']}")
        slugs.add(slug)
    if "index" not in slugs:
        raise ValueError("Documentation navigation requires an index page")
    return version, items


def render(version, items, current, fragment: str) -> str:
    links = []
    for item in items:
        slug = item["slug"]
        current_attribute = ' aria-current="page"' if slug == current["slug"] else ""
        links.append(
            f'<a href="{slug}.html"{current_attribute}>{html.escape(item["title"])}</a>'
        )
    title = html.escape(current["title"])
    milestone = html.escape(version["milestone"])
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Illuin {milestone} user documentation: {title}">
  <title>{title} · Illuin {milestone} docs</title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to content</a>
  <div class="layout">
    <aside class="sidebar">
      <strong>Illuin {milestone} documentation</strong>
      <p class="meta">Documentation format {version['documentation_format']} · English</p>
      <nav aria-label="Documentation">{''.join(links)}</nav>
    </aside>
    <main id="main-content">
{fragment}
      <footer>Illuin {milestone} · Versioned static documentation · No external runtime assets</footer>
    </main>
  </div>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clean", action="store_true", help="Remove generated output first")
    args = parser.parse_args()
    version, items = navigation()
    if args.clean and OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    (OUTPUT / "assets").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SITE / "assets" / "style.css", OUTPUT / "assets" / "style.css")
    for item in items:
        fragment = (SITE / "content" / item["file"]).read_text(encoding="utf-8")
        if "<script" in fragment.lower():
            raise ValueError(f"Scripts are not allowed in documentation: {item['file']}")
        page = render(version, items, item, fragment)
        (OUTPUT / f"{item['slug']}.html").write_text(page, encoding="utf-8", newline="\n")
    (OUTPUT / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Built {len(items)} documentation pages in {OUTPUT}")


if __name__ == "__main__":
    main()
