# Illuin documentation site

This directory contains the versioned English M1 user guide and its reproducible static-site generator. The generator is a development/CI tool only; Illuin runtime assets remain embedded in the application binary.

## Requirements

- Python 3.12 (the CI workflow pins this version)
- No third-party Python packages, Node packages, network downloads, or documentation accounts

## Build and validate

From the repository root:

```bash
python3 docs/build.py --clean
python3 docs/check_links.py
```

The first command deterministically generates `docs/public` from `docs/site/nav.json`, `docs/site/version.json`, the HTML fragments in `docs/site/content`, and the shared stylesheet. It contains no generation timestamp. The second command validates navigation coverage, every internal file link and fragment, portable relative URLs, external URL safety, and secret-free example patterns.

An optional networked external-link check is available when network access is appropriate. It uses `curl` when installed and falls back to Python's standard-library HTTP client otherwise:

```bash
python3 docs/check_links.py --external
```

CI runs the clean build and local link check on every pull request. The external network check is optional so CI does not depend on third-party availability.

## Add or edit a page

1. Edit or add a fragment in `docs/site/content`.
2. Register it in `docs/site/nav.json`; the slug and filename must match.
3. Add it to the documentation map in `docs/site/content/index.html` and the README documentation links.
4. Run the clean build and link check, then review the generated HTML.

`docs/public` is generated output and is intentionally not committed. It can be copied to any static HTTP host; this repository does not create a hosted documentation account or deployment.
