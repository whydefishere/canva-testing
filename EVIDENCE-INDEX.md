# Evidence index — com.canva.editor (Canva 2.386.0 on SM-X115)

Workspace convention: new evidence lives under `results/`, numbered by test. Original artefacts
(`base_2_.apk`, JADX/smali trees, `static.pdf`) are untouched; `analysis/` holds derived static data.

## Session 1 — F-02 dynamic validation (2026-11-15)

Full narrative and commands: `results/F-02/REPORT-F-02.md`.

| ID | Test | Verdict | Evidence |
|----|------|---------|----------|
| T00 | Installed build identity + manifest re-verified (2.386.0, versionCode 29804807; SplashActivity exported/singleTask, 12 VIEW filters) | baseline | `00-installed-apks/installed-base-2386.apk`, `00-installed-apks/installed-manifest.xmltree.txt` |
| T01 | `query-activities` deep-link map for 9 URLs | baseline | `F-02/03-resolver-map.txt` |
| T02 | `/templates` deep link | in-app Home | `F-02/A2-canva-templates/` |
| T03 | `/settings` deep link (discriminator) | chooser → external browser | `F-02/A1-canva-settings/` |
| T04 | `com.canva.editor://www.canva.com/settings` | Home | `F-02/A3-scheme-settings/` |
| T05 | Zero-permission app (com.hermes.poc) sends plain VIEW | app routes in-app | `F-02/P0-control-plain/`, `tools/poc/` |
| T06 | nested `deepLinkIntentKey` = evil host | rejected → Home | `F-02/P1-nested-evil/` |
| T07 | nested = `/settings` (outer `/templates`) | inner wins → browser | `F-02/P2-outer-templates-inner-settings/` |
| T08 | nested = `/templates` (outer `/settings`) | inner wins → Home | `F-02/R2-outer-settings-inner-templates/` |
| T09 | nested canary Activity | never started → no redirection | `F-02/P3-nested-canary/` |
| T10 | control: nested = `/templates` | Home (effect is the URL) | `F-02/C1-inner-templates-control/` |
| T11 | `/login/transfer/start` sent directly | browser only — Canva not matched | `F-02/N1-direct-transfer-start/` |
| T12 | same URL as nested extra, ×4 | `LoginXActivity` (4/4) | `F-02/T5-…`, `T6-…`, `T9-…`, `T10-…` |
| T13 | `redirect_url=@evil.example` in transfer | no redirect to evil (app uses its own PKCE URL) | run captured in `F-02/T5-…/logcat.txt` + dumpsys dump (`/tmp/act*.txt`, CCT URL quoted in report) |
| T14 | `content://` / `file://` VIEW from another app | accepted, no crash; permission prompt seen once | `F-02/logcat` runs, `F-02/05-perm-*.png`, `F-02/04-perm-prompt.xml` |
| T15 | fuzz-lite (8 KB path, `%00`, `javascript:`, no data) | no crash/ANR | crash buffer empty during run (see report §D8) |

## Session 2 — F-01 dynamic validation (2026-11-15, same device/build)

Full narrative: `results/F-01/REPORT-F-01.md`.

| ID | Test | Verdict | Evidence |
|----|------|---------|----------|
| U01 | start `CustomTabFlowActivity` with `BROWSER_FLOW_URL=https://example.org/hermes-f01` | arbitrary URL opens in a Custom Tab inside Canva's task | `F-01/A-arbitrary-url/` (cmd, activities, logcat, screen.png showing `example.org`) |
| U02 | inject `VIEW canvaeditor://external-payment-v2?status=success` into the running flow (explicit) | flow finishes, Canva task + CCT torn down | `F-01/B-injection/` |
| U03 | same, with before/after activity dumps | task #343 gone, 0 `CustomTabFlowActivity` records, top = previous app | `F-01/B2-repro/before.txt`, `after.txt` |
| U04 | injection delivered **implicitly** (no component, browser-link style) | system resolves to the activity; same path | `F-01/B-injection/` logcat (`START … cmp=…CustomTabFlowActivity`) |
| U05 | PoC `startActivityForResult` + injection, capture caller result bundle | no `onActivityResult` delivered | `F-01/C-result-capture/`, `F-01/D-poc-result/` |

Notes: device not rooted (no Frida server, `su` absent) → evidence is activity/task/UI state, not hooks.
No account or billing state was touched; no purchase flow was started.


Notes / honesty:
- Screenshots of Canva's WebView-based screens are black; screen identity was taken from
  `dumpsys window`/`dumpsys activity activities`, not from the images (vision models confabulate on these).
- The permission prompt in T14 reproduced once and not in two retries → recorded as an observation, not a
  finding.
- All runtime permissions on the test device are currently `granted=false`; the app was signed in throughout.
