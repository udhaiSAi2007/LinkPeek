<<<<<<< HEAD
# LinkPeek — Safe URL Preview

A Flask student project that previews public webpage metadata and checks a URL for common phishing indicators.

## Features
- Preview page title, description, Open Graph image, final URL and domain.
- Basic heuristic risk score for suspicious URL patterns.
- HTTPS indicator and redirect inspection.
- Blocks localhost, private, loopback, link-local and reserved IP destinations.
- Re-validates each redirect and limits redirects, response size and request time.

## Run locally
1. Install Python 3.10+.
2. Open a terminal in this folder.
3. Create and activate a virtual environment (recommended).
4. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. Start the app:

   ```bash
   python app.py
   ```

6. Open `http://127.0.0.1:5000` and try `https://example.com`.

## Important security notes
This is an educational prototype, not a production-grade URL reputation service. The score is heuristic and cannot prove a site is safe or malicious. Do not use it as the sole basis for security decisions.

For production, use a dedicated outbound-fetch service with network-level egress restrictions, DNS pinning / rebinding protection, strict redirect and content policies, rate limiting, logging, and a maintained threat-intelligence API such as Google Safe Browsing or another reputable provider. The preview image is loaded by the visitor's browser from the target site; for a stricter privacy model, proxy and sanitize images or disable them. Never render the target site's HTML or execute its scripts.

## GitHub
Create a new repository named `LinkPeek`, then:

```bash
git init
git add .
git commit -m "Initial LinkPeek project"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/LinkPeek.git
git push -u origin main
```
=======
# LinkPeek
LinkPeek is a cybersecurity web application that previews URLs safely and detects potential phishing links using URL analysis, HTTPS checks, and suspicious pattern detection.
>>>>>>> 76d775d8dcc085ba2e515890fb41421bbb02eb48
