"""Well-known sites that the model tends to flag by mistake.

Only an EXACT host match counts (after removing 'www.'). Subdomains are not
trusted automatically, because places like sites.google.com host pages that
anyone can create. Add your own entries as needed.
"""
from features import split_url

TRUSTED_HOSTS = {
    "google.com", "accounts.google.com", "github.com", "amazon.in", "amazon.com",
    "microsoft.com", "login.microsoftonline.com", "apple.com", "wikipedia.org",
    "en.wikipedia.org", "linkedin.com", "flipkart.com", "onlinesbi.sbi",
    "hdfcbank.com", "icicibank.com", "paypal.com",
}


def is_trusted(url: str) -> bool:
    # Browsers read '\' like '/', Python does not, so never trust such links.
    if "\\" in url:
        return False
    return split_url(url)[0] in TRUSTED_HOSTS
