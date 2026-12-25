"""Find the links inside a pasted email or SMS. Nothing is opened."""
import re

# endings accepted for links written without http:// or www.
ENDINGS = ("com|in|org|net|co|info|io|ly|me|xyz|top|tk|ml|ga|cf|gq|gl|gd|gy|app|site|"
           "online|shop|club|live|link|click|buzz|icu|ru|cn|uk|us|biz|edu|gov|sbi|bank")

LINK = re.compile(
    r"https?://[^\s<>\"']+"                                  # http://...
    r"|(?<![@\w.\-/])(?:"                                    # not inside an email address
    r"www\.[^\s<>\"']+"                                      # www....
    r"|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/[^\s<>\"']*"         # 192.168.1.1/...
    r"|(?:[a-z0-9\-]+\.)+(?:" + ENDINGS + r")(?![\w\-@]|\.\w)(?::\d+)?(?:[/?#][^\s<>\"']*)?"
    r")",
    re.IGNORECASE)


def find_links(message: str, limit: int = 30) -> list:
    """Return the links in the order they appear, without repeats."""
    links = []
    for match in LINK.finditer(message):
        link = match.group().rstrip(".,;:!?)]}>*")
        if link and link not in links:
            links.append(link)
    return links[:limit]