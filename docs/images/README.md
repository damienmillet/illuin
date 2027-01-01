# Screenshot provenance

These images were captured from the real Illuin application at commit `f018fca333896cad4b40e3880dc10dc9ede835df`, before the documentation-only changes in this PR.

- Capture tooling: Playwright 1.66.1 with Chromium Headless Shell 161.0.8219.4, viewport 1440×1000, light color scheme.
- The application and HTTP fixtures listened only on ephemeral `127.0.0.1` ports. The browser made zero external requests.
- All accounts and monitor data were synthetic: Website, API Health, Legacy Worker, and Paused Job. The public page contains the first three monitors and real check/timeline data from the loopback fixture.
- Random session/API credentials were used only to configure the fixture, were never displayed, and were deleted. The temporary database and fixture processes were destroyed after capture.
- The dashboard account bar was hidden solely to exclude identity information. Automatic refresh was paused during the still capture to prevent a swap; no monitor content was altered.
- Both images were reviewed visually and with OCR. No usernames, passwords, tokens, credentials, sensitive URLs, or production data are visible.

## SHA-256

- `dashboard.png`: `aabf3c9c9963659184fe1500d159f018c184c66c90331dc2e8df046d1ec77add`
- `status-page.png`: `308e1dd3c2a15f1cc6e737e795c6e0df317283272b2e12b2103a417e2d3ea448`
