"""Check URLs from the command line: python predict.py <url> [<url> ...]"""
import sys
from pathlib import Path

import joblib

from explain import highlight
from features import warning_signs
from trusted import is_trusted

# use the newest model that exists
bundle = joblib.load(next(f for f in ("model_v3.joblib", "model_v2.joblib", "model.joblib")
                          if Path(f).exists()))


def check(url: str) -> dict:
    p = float(bundle["model"].predict_proba([url])[0][1])
    verdict = "Likely phishing" if p >= 0.7 else "Suspicious" if p >= 0.3 else "Looks safe"
    if is_trusted(url):
        verdict = "Known site"
    flagged = verdict in ("Suspicious", "Likely phishing")
    parts = highlight(bundle["model"], url) if flagged else []
    return {"url": url, "score": p, "verdict": verdict, "signs": warning_signs(url), "parts": parts}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for u in sys.argv[1:]:
        r = check(u)
        print(f"{r['verdict']:16s} {r['score']:.0%}  {u}")
        for s in r["signs"]:
            print("                  -", s)
        risky = [text for text, flag in r["parts"] if flag]
        if risky:
            print("                  Risky parts:", " | ".join(risky))