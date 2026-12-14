# CryptoBox — Password Security Toolkit

Cybrexa Cybersecurity Internship — Project 02/04

**Live demo:** cybrexa-crypto-box.netlify.app

## Features

| Module | What it does |
|--------|-------------|
| Strength Analyzer | Real-time strength meter (5 levels), entropy in bits, time-to-crack estimate, 6-point criteria checklist |
| Password Generator | Cryptographically secure (`crypto.getRandomValues`), length 8–32, configurable charset, copy-to-clipboard |
| Breach Checker | Checks against 100 most common passwords, returns WARN or SAFE |

## Stack

Vanilla HTML5 / CSS3 / JavaScript. No frameworks, no build step, no data leaves the browser.

## Running locally

```bash
python3 -m http.server 8000
```

Visit `http://localhost:8000`.

## Deployment

Deploy to Netlify or GitHub Pages — static, no build command needed.

## Security notes

- Generator uses `crypto.getRandomValues()` — cryptographically secure, not `Math.random()`
- Guaranteed character-set inclusion with post-generation shuffle to avoid positional bias
- All input stays client-side — no network requests made
- Breach check is case-insensitive to catch trivial capitalisation variations
