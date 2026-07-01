# LinkSentinel

**Privacy-first URL Security Analyzer**

LinkSentinel is a lightweight, 100% client-side tool for inspecting suspicious URLs *before* you open them. It runs entirely inside your browser tab — there is no backend, no API, no analytics, and no network request of any kind. Paste a link, and every check happens locally using deterministic JavaScript heuristics.

> No cloud. No API. No tracking. No exceptions.

https://parksoju-ai.github.io/urlsentinel/
---

## Overview

Phishing and malware links rely on victims not looking closely. LinkSentinel gives you a fast, explainable second opinion: a 0–100 security score, a full breakdown of *why* each finding matters, and a set of tools to decode, clean, and compare URLs — all without ever sending the URL anywhere.

## Features

- **URL structure checks** — invalid syntax, excessive length, nested URLs, duplicate/excessive parameters, suspicious fragments
- **Protocol detection** — `http`, `https`, `javascript:`, `data:`, `blob:`, `ftp:`, `file:`, `mailto:`
- **Domain analysis** — IPv4/IPv6 hosts, private IP ranges, localhost, punycode, unicode domains, mixed alphabets, look-alike/typosquat domains, excessive subdomains, high-abuse TLDs
- **Credential detection** — `user:pass@host` patterns used to disguise real destinations
- **Tracking parameter detection** — `utm_*`, `fbclid`, `gclid`, and more, with one-click removal
- **Encoded content detection** — Base64, hex, percent-encoding, unicode escapes, multi-layer double encoding
- **Dangerous file warnings** — `.exe`, `.scr`, `.bat`, `.apk`, `.zip`, and other risky extensions
- **Phishing wording signals** — urgency and credential-themed language, scored as one signal among many
- **Explainable findings** — every finding includes severity, category, plain-language explanation, and a recommendation
- **Tools panel** — decode, normalize, remove tracking params, copy clean URL, copy/export report (TXT, JSON, HTML)
- **Compare Mode** — check two domains side by side with a character-level diff and similarity score
- **Batch scanning** — drag and drop a `.txt`, `.csv`, `.json`, `.log`, or `.md` file to scan every URL inside it

## Screenshots

*(placeholder — add screenshots of the hero, results panel, and findings list here)*

```
assets/screenshot-hero.png
assets/screenshot-results.png
assets/screenshot-findings.png
```

## Installation

LinkSentinel has no build step and no dependencies.

```bash
git clone https://github.com/your-org/linksentinel.git
cd linksentinel
```

Then simply open `index.html` in your browser. That's it.

### Local server (optional)

Some browsers restrict certain APIs (like clipboard access) on `file://` URLs. If you run into that, serve the folder locally:

```bash
python3 -m http.server 8080
# then visit http://localhost:8080
```

## GitHub Pages Deployment

1. Push this repository to GitHub.
2. Go to **Settings → Pages**.
3. Under **Source**, select the `main` branch and `/ (root)` folder.
4. Save. Your site will be live at `https://<your-username>.github.io/linksentinel/` within a few minutes.

No build pipeline, environment variables, or secrets are required.

## Self Hosting

Because LinkSentinel is a static site with zero external dependencies, it can be hosted anywhere that serves static files: GitHub Pages, Cloudflare Pages, Netlify, S3, or your own web server. Just copy the files as-is.

## Privacy

- Every analysis happens in `analyzer.js`/`heuristics.js`, executed locally in your browser.
- The project makes **zero** network requests — no fonts, no CDNs, no telemetry, no third-party scripts.
- No cookies, no local storage of your URLs, no server logs (there is no server).
- You can verify this yourself: open your browser's Network tab while using the tool.

## Roadmap

- [ ] Browser extension (right-click "Analyze with LinkSentinel")
- [ ] QR code scanner with built-in URL analysis
- [ ] Email link scanner (paste raw email source)
- [ ] Bulk URL analysis from clipboard/CSV export
- [ ] Custom, user-defined detection rules
- [ ] CLI version (Node.js, offline)
- [ ] Desktop version (Tauri/Electron, offline)

## FAQ

**Does LinkSentinel "know" if a link is malicious?**
No. It runs local, deterministic heuristics — pattern matching, not a live threat database. Treat the score as a well-informed first opinion, not a verdict.

**Does it check the URL against VirusTotal, Google Safe Browsing, etc.?**
No, intentionally. Doing so would require sending your data off your device, which conflicts with the project's core privacy guarantee.

**Can I use this offline?**
Yes — that's the default mode. Download the repository and open `index.html` with no internet connection at all.

**Will you add analytics later?**
No. This is a hard project constraint, not a temporary state.

## Contributing

Contributions are welcome. Please keep the core privacy guarantee intact — no network calls of any kind should ever be introduced into `analyzer.js`, `heuristics.js`, `app.js`, or any other module.

1. Fork the repository
2. Create a feature branch
3. Keep modules single-responsibility (see file structure below)
4. Comment non-obvious heuristic logic
5. Open a pull request describing the change and its rationale

### Project structure

```
linksentinel/
├── index.html      Markup and layout
├── style.css        Design system and responsive styles
├── app.js           UI controller — wires DOM events to the modules below
├── analyzer.js       Orchestrates heuristics, builds stats, computes the score
├── heuristics.js      The detection rule library (one rule = one function)
├── report.js          TXT / JSON / HTML report generation
├── utils.js           Generic helpers (entropy, encoding, diffing, etc.)
├── assets/            Icons and screenshots
├── README.md
└── LICENSE
```

## License

MIT — see [LICENSE](./LICENSE).
