# Third-party runtime asset notices

## HTMX 2.0.4

- Vendored files: `htmx-2.0.4.min.js` and `HTMX-LICENSE.txt`.
- Project: https://github.com/bigskysoftware/htmx
- Package sources: https://unpkg.com/htmx.org@2.0.4/dist/htmx.min.js and https://unpkg.com/htmx.org@2.0.4/LICENSE
- Both files were verified byte-identical to the corresponding files in the `v2.0.4` GitHub tag.
- JavaScript SHA-256: `e209dda5c8235479f3166defc7750e1dbcd5a5c1808b7792fc2e6733768fb447`.
- License SHA-256: `d3d2456f76414f2456104660ebd65aff1c04cd7966b942bdabd63f3cdb316a38`.
- License: Zero-Clause BSD. The complete license is retained in `HTMX-LICENSE.txt`, embedded in the binary, and served at `/assets/htmx.LICENSE.txt`.

Illuin embeds both files at compile time and serves them from its own router. The dashboard makes no runtime request to a CDN or other external asset host.
