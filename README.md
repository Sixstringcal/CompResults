# CompResults

> **Unofficial Community Project:** CompResults is an independent, third-party web app built in **Jalvin**. It is **not affiliated with, endorsed by, or maintained by the World Cube Association (WCA)**. Authoritative competition results and records are always published at [worldcubeassociation.org](https://www.worldcubeassociation.org).

A fast, GitHub Pages-compatible live results viewer and scoretaking client built in **Jalvin**, supporting 2026 speedcubing round formats (including **Dual Rounds** and **Head to Head**) via the public WCA ILR (Integrated Live Results) API — without modifying WCIF directly.

## Features

- **Home Page & Records Feed**:
  - Live competition listing from the WCA ILR API (`/api/v1/competitions/live`) with status tabs (`All`, `In progress`, `Recent`, `Upcoming`) and instant search.
  - **New results & records** panel with **`Records` | `Latest` | `Podiums`** tabs (`Records` first):
    - **Records**: National, Continental, and World Records (`NR` / `CR` / `WR` only, no PRs) scanned across recent competitions via `/api/v1/competitions/:id/results` plus live comparisons against `/api/v0/records` for in-progress competitions.
    - **Podiums**: Main-event gold medalists (`🥇`) with event SVG icons.
- **Dark Mode & 11 Global Languages**:
  - Sun/moon Light/Dark theme toggle persisted in `localStorage` (respects OS preference).
  - Localized across English, Spanish, Chinese, French, German, Portuguese, Polish, Japanese, Korean, Russian, and Italian.
- **2026 Round Formats**:
  - **Average of 5 (`a`)** & **Best of 2 Cutoff**
  - **Mean of 3 (`m`)** & **Best of 1/2 Cutoff**
  - **Best of 1 (`1`), Best of 2 (`2`), Best of 3 (`3`)** (with Mo3 for 4BLD/5BLD)
  - **Best of 5 (`5`)** (2026 3BLD format, ranked by best single + Ao5 tracking)
  - **Dual Rounds (`linkedRounds`, Reg 9v)**: Unified **Combined Leaderboard** merging linked rounds by global rank + individual round split views
  - **Head to Head (`h`, Article I)**: Knockout Bracket (Round of 16, Quarterfinals, Semifinals, Third Place, Final) with set-by-set & race-by-race solve breakdowns + Stage Standings (single records eligible, no averages per Reg 9i4)
  - **Fewest Moves (`333fm`)**: Move counts, >80 move DNF rule (Reg E2d1), ×100 mean formatting
  - **Multi-Blind (`333mbf`)**: Full `0DDTTTTTMM` encoding/decoding, Reg 9f12c & H1b validation
- **Staff-Only ILR Scoretaking & Round Administration (No WCIF Writes)**:
  - Read-only by default when signed out (zero edit controls shown to spectators).
  - Editing unlocks only when signed in via **WCA OAuth 2.0 Implicit Grant** (`response_type=token`, `scope=public manage_competitions` — **no client secret needed**) and only for competitions where the signed-in user is a **Delegate**, **Organizer**, or **ILR Scoretaker** (`GET /api/v1/competitions/:id/scoretakers`).
  - Fast digit entry (`1234` → `12.34`, `12345` → `1:23.45`, `d` = DNF, `s` = DNS), real-time Best/Average/BPA/WPA preview, cutoff/time-limit/spread warnings, single submit (`POST /api/v1/competitions/:id/live/rounds/:round_id`), and **Batch Queue** (`POST .../batch`), strictly omitting `0` attempts per ILR validation.
  - Round lifecycle actions: Open (`PUT .../open`), Clear (`PUT .../clear`), Close (`DELETE .../close`), Clear Competitor (`PUT .../:reg_id/clear`), Add Competitor (`PUT .../:reg_id`), Quit Competitor (`DELETE .../:reg_id`).

## Development & Testing

```bash
npm install
npm run check      # Type-check all .jalvin sources & tests
npm run dev        # Start local Vite dev server
npm test           # Run all 7 pure-Jalvin test suites (29 tests)
```

## Deploying to GitHub Pages

1. Push this repository to GitHub (branch `main`).
2. In your GitHub repo, go to **Settings → Pages → Source** and select **GitHub Actions**.
3. The included `.github/workflows/deploy-pages.yml` builds with `VITE_BASE_PATH="./"` (relative asset paths), runs `npm run check` and `npm test`, and publishes `dist/` (with `.nojekyll`) directly to GitHub Pages.
4. For staff scoretaking sign-in on production, register a public (non-confidential) OAuth application at `https://www.worldcubeassociation.org/oauth/applications` with your deployed GitHub Pages URL as the Redirect URI and enter its public Application UID in the **Sign in** dialog.

## Privacy, Data Policy & Licenses

- **Privacy & Data Policy:** See [PRIVACY.md](./PRIVACY.md) — CompResults is 100% client-side with zero backend storage, zero analytics, and zero tracking cookies.
- **License:** Released under the [MIT License](./LICENSE).
- **Third-Party Licenses & Trademarks:** See [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md) (includes MIT attribution for `@cubing/icons` blindfolded event SVGs).
