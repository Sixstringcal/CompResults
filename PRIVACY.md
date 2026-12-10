# Privacy & Data Policy

**Effective Date:** December 9, 2026

CompResults is an independent, unofficial community web application and is **not affiliated with, endorsed by, or maintained by the World Cube Association (WCA)**.

## 1. No Backend Server, No Tracking, No Analytics
CompResults is a **100% static, client-side web application** (designed for GitHub Pages).
- CompResults **does not operate a backend database or server**.
- CompResults **does not collect, store, sell, or share** personal data on any server controlled by CompResults.
- CompResults **does not use advertising trackers, third-party analytics, or tracking cookies**.

## 2. Data Accessed Directly From Your Browser
All competition schedules, results, records, and podiums are fetched **directly from your browser** via public WCA API endpoints (`https://www.worldcubeassociation.org/api/...` or `https://staging.worldcubeassociation.org/api/...`).

### Optional Staff Sign-In (WCA OAuth 2.0)
Spectators never need to sign in. If you are a competition Delegate, Organizer, or Scoretaker and choose to sign in via WCA OAuth 2.0 (`public manage_competitions` scope):
- Your browser receives an OAuth access token directly from the WCA.
- The token is used solely in requests sent directly from your browser to `worldcubeassociation.org` to verify your WCA profile (`/api/v0/me`), check which competitions you manage or scoretake (`/api/v1/competitions/:id/scoretakers`), and submit scoretaking updates you explicitly initiate.
- Your OAuth token is **never** sent to any third-party or CompResults server.

## 3. Local Browser Storage (`localStorage`)
CompResults stores only minimal preferences in your browser's `localStorage` so settings persist across page reloads:
- Theme preference (`light` / `dark`)
- Selected display language (`en`, `es`, `zh`, etc.)
- Selected API environment (`production` / `staging`)
- Optional WCA OAuth Application UID and active OAuth access token (only when signed in)

You can delete all locally stored data at any time by clicking **Sign out** in the app header or clearing site data in your browser settings.

## 4. Third-Party Services & Hosting
- **World Cube Association (WCA):** Requests to `worldcubeassociation.org` are governed by the [WCA Privacy Policy](https://www.worldcubeassociation.org/privacy). Public competition results and competitor names displayed by CompResults come directly from the WCA API.
- **Static Hosting (e.g., GitHub Pages):** The static files are delivered by the hosting provider (such as GitHub Pages), which may log standard HTTP access metadata (e.g., IP address, user agent) under the host's own privacy statement (e.g., [GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)).
- **Fonts:** Web fonts (Roboto) may be loaded from Google Fonts if enabled by your browser.

## 5. Your Rights & Revoking Access (GDPR / CCPA)
- **Revoke OAuth access at any time:** Visit [WCA Authorized Applications](https://www.worldcubeassociation.org/oauth/authorized_applications) and revoke CompResults.
- **Remove local data:** Click **Sign out** or clear site storage for CompResults in your browser.
- **Competition records & personal WCA profile data:** CompResults does not store or own competition results. For corrections or privacy requests regarding WCA competition data, please contact the WCA directly via [worldcubeassociation.org/contact](https://www.worldcubeassociation.org/contact).

## 6. Unofficial Display Disclaimer
Results and records shown in CompResults are provided **as-is** for informational convenience. Authoritative competition results and records are always published on [worldcubeassociation.org](https://www.worldcubeassociation.org).
