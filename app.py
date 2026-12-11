from flask import Flask, render_template, request
from urllib.parse import urlparse, urljoin
import ipaddress, socket, requests, re
from bs4 import BeautifulSoup

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "update", "secure", "password",
    "wallet", "banking", "confirm", "signin", "support"
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "shorturl.at"}

def validate_public_url(raw):
    raw = (raw or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid URL (maximum 2,048 characters).")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP or HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords are not allowed.")
    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("Local network addresses are not allowed.")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("The domain could not be resolved.")
    if not infos:
        raise ValueError("The domain could not be resolved.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError("Private, local, and reserved network addresses are blocked.")
    return raw

def safe_fetch(start_url):
    current = start_url
    headers = {"User-Agent": "LinkPeekPreview/1.0 (+safe metadata preview)", "Accept": "text/html"}
    for _ in range(4):
        current = validate_public_url(current)
        response = requests.get(
            current, headers=headers, timeout=(4, 7), allow_redirects=False,
            stream=True, verify=True
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("The destination returned an invalid redirect.")
            current = urljoin(current, location)
            continue
        content_type = response.headers.get("Content-Type", "").lower()
        if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
            response.close()
            raise ValueError("This link does not appear to point to an HTML webpage.")
        chunks, total = [], 0
        for chunk in response.iter_content(8192):
            total += len(chunk)
            if total > 512 * 1024:
                break
            chunks.append(chunk)
        final_url = response.url
        response.close()
        return final_url, b"".join(chunks).decode("utf-8", errors="replace")
    raise ValueError("Too many redirects. Preview stopped for safety.")

def analyze(url, final_url, html):
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else "No page title found"
    description = ""
    meta = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    if meta:
        description = meta.get("content", "").strip()
    if not description:
        og = soup.find("meta", property="og:description")
        if og:
            description = og.get("content", "").strip()
    image = ""
    og_image = soup.find("meta", property="og:image")
    if og_image and og_image.get("content"):
        image = urljoin(final_url, og_image["content"])
        if urlparse(image).scheme not in ("http", "https"):
            image = ""

    parsed = urlparse(final_url)
    host = (parsed.hostname or "").lower()
    checks = []
    score = 0

    if parsed.scheme != "https":
        score += 20
        checks.append(("warning", "The final page does not use HTTPS (+20)"))
    else:
        checks.append(("good", "HTTPS connection is used"))

    if host in SHORTENERS:
        score += 20
        checks.append(("warning", "A URL-shortening service hides the final destination (+20)"))

    if "xn--" in host:
        score += 25
        checks.append(("warning", "Internationalized domain (punycode) detected (+25)"))

    if len(host) > 45 or host.count(".") >= 4:
        score += 10
        checks.append(("warning", "Unusually long or deeply nested domain (+10)"))

    if re.search(r"@|%40", url):
        score += 20
        checks.append(("warning", "URL contains an @ symbol or encoded equivalent (+20)"))

    matched = [word for word in SUSPICIOUS_WORDS if word in (host + parsed.path + parsed.query).lower()]
    if matched:
        score += min(25, 5 * len(matched))
        checks.append(("warning", "Sensitive-action words in URL: " + ", ".join(matched[:5])))
    if not any(c[0] == "warning" for c in checks):
        checks.append(("good", "No obvious URL red flags were detected"))

    score = min(score, 100)
    if score >= 50:
        level, label = "high", "High risk indicators"
    elif score >= 20:
        level, label = "medium", "Some caution advised"
    else:
        level, label = "low", "No obvious red flags"

    return {
        "title": title[:180], "description": description[:500] or "No description available.",
        "image": image, "domain": host, "final_url": final_url,
        "https": parsed.scheme == "https", "score": score,
        "level": level, "label": label, "checks": checks
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result, error, submitted = None, None, ""
    if request.method == "POST":
        submitted = request.form.get("url", "")
        try:
            safe_url = validate_public_url(submitted)
            final_url, html = safe_fetch(safe_url)
            result = analyze(safe_url, final_url, html)
        except (ValueError, requests.RequestException) as exc:
            error = str(exc) if isinstance(exc, ValueError) else "The website could not be reached safely. Try again later."
    return render_template("index.html", result=result, error=error, submitted=submitted)

if __name__ == "__main__":
    app.run(debug=True)
