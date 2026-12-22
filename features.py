"""Turn a URL into numbers a machine learning model can use.

The URL is only read as text. It is never opened.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

SUSPICIOUS_WORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm",
                    "bank", "paypal", "password", "webscr", "auth", "wallet", "free", "bonus"]
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy"}


def normalise(url: str) -> str:
    """Remove 'http(s)://' and a leading 'www.'.

    In the training data about 95% of safe URLs start with https://www. and few
    phishing ones do. Without this step the model learns that shortcut.
    """
    url = url.strip()
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", url)
    url = re.sub(r"^www\.", "", url, flags=re.IGNORECASE)
    return url.rstrip("/")


def split_url(url: str):
    """Return (host, path, query) of a URL."""
    text = normalise(url)
    try:
        parts = urlsplit("http://" + text)
        return (parts.hostname or ""), parts.path, parts.query
    except ValueError:  # badly formed, e.g. unmatched [ ]
        return text.split("/")[0].lower(), "", ""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def entropy(text: str) -> float:
    """How random the text looks."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def extract(url: str) -> dict:
    text = normalise(url)
    low = text.lower()
    host, path, query = split_url(url)
    labels = host.split(".")
    return {
        "url_length": len(text),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dots": text.count("."),
        "hyphens_in_host": host.count("-"),
        "underscores": text.count("_"),
        "slashes": text.count("/"),
        "at_symbols": text.count("@"),
        "ampersands": text.count("&"),
        "equals": text.count("="),
        "percents": text.count("%"),
        "digits_in_url": sum(c.isdigit() for c in text),
        "digit_ratio_host": sum(c.isdigit() for c in host) / max(len(host), 1),
        "subdomains": max(len(labels) - 2, 0),
        "longest_host_part": max(map(len, labels), default=0),
        "host_entropy": entropy(host),
        "url_entropy": entropy(text),
        "host_is_ip": int(is_ip(host)),
        "punycode": int("xn--" in host),
        "shortener": int(host in SHORTENERS),
        "suspicious_words": sum(w in low for w in SUSPICIOUS_WORDS),
        "double_slash_in_path": int("//" in path),
    }


def warning_signs(url: str) -> list:
    """Plain-language red flags, shown next to the model's verdict."""
    f = extract(url)
    low = normalise(url).lower()
    signs = []
    if url.strip().lower().startswith("http://"):
        signs.append("Uses http, so the connection is not encrypted")
    if f["host_is_ip"]:
        signs.append("Uses a raw IP address instead of a domain name")
    if f["at_symbols"]:
        signs.append("Contains '@', which can hide the real destination")
    if f["punycode"]:
        signs.append("Domain uses punycode (possible look-alike letters)")
    if f["shortener"]:
        signs.append("Link shortener hides the real destination")
    if f["subdomains"] >= 3:
        signs.append("Unusually many subdomains")
    if f["hyphens_in_host"] >= 2:
        signs.append("Several hyphens in the domain")
    words = [w for w in SUSPICIOUS_WORDS if w in low]
    if words:
        signs.append("Contains words common in phishing: " + ", ".join(words))
    return signs
