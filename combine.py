"""Combine character patterns with URL features. Saves model_v3.joblib."""
from pathlib import Path
import urllib.request

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import make_pipeline, make_union
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from features import normalise
from train import normalise_all, site_of, split, to_table

FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
FRESH = Path("data/raw/openphish_later.txt")


def chars():
    return make_pipeline(
        FunctionTransformer(normalise_all),
        TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3,
                        max_features=100_000, sublinear_tf=True))


def main():
    data = pd.read_csv("data/step1/train.csv")
    data["site"] = data.url.map(site_of)
    train, valid = split(data, 0.20)

    if not FRESH.exists():
        urllib.request.urlretrieve(FEED, FRESH)
    old_sites = set(data.site)
    for name in ["test_original", "test_new_phishing"]:
        old_sites |= set(pd.read_csv(f"data/step1/{name}.csv").url.map(site_of))
    fresh = [u.strip() for u in FRESH.read_text().splitlines() if u.strip()]
    fresh = [u for u in dict.fromkeys(fresh) if site_of(u) not in old_sites]

    combined = make_pipeline(
        make_union(chars(), make_pipeline(FunctionTransformer(to_table), StandardScaler())),
        LogisticRegression(C=5, max_iter=5000, class_weight="balanced"))
    forest = make_pipeline(
        FunctionTransformer(to_table),
        RandomForestClassifier(n_estimators=150, min_samples_leaf=3,
                               class_weight="balanced", random_state=42, n_jobs=-1))
    combined.fit(train.url.tolist(), train.label)
    forest.fit(train.url.tolist(), train.label)
    joblib.dump({"name": "character n-grams + URL features (Logistic Regression)",
                 "model": combined}, "model_v3.joblib", compress=3)
    current = joblib.load("model_v2.joblib")["model"]

    def p(model, urls):
        return model.predict_proba(urls)[:, 1]

    scorers = {
        "current": lambda u: p(current, u),
        "combined features": lambda u: p(combined, u),
        "average with forest": lambda u: (p(current, u) + p(forest, u)) / 2,
    }

    # compare at the same false-alarm rate on validation as the app has today
    safe = valid.label.values == 0
    rate = (scorers["current"](valid.url.tolist())[safe] >= 0.3).mean()
    print(f"validation false-alarm rate held at {rate:.2%}; fresh links: {len(fresh)}")
    for name, f in scorers.items():
        v = f(valid.url.tolist())
        cut = 0.3 if name == "current" else float(np.quantile(v[safe], 1 - rate))
        line = (f"\n{name}: cut-off {cut:.2f}, validation AP "
                f"{average_precision_score(valid.label, v):.3f}, "
                f"validation caught {(v[~safe] >= cut).sum()}/{(~safe).sum()}")
        for test in ["test_original", "test_new_phishing", "test_account_pages"]:
            d = pd.read_csv(f"data/step1/{test}.csv")
            flag = f(d.url.tolist()) >= cut
            if d.label.any():
                line += f"\n  {test}: caught {flag[d.label == 1].sum()}/{d.label.sum()}"
            if (d.label == 0).any():
                line += f"\n  {test}: false alarms {flag[d.label == 0].sum()}/{(d.label == 0).sum()}"
        line += f"\n  fresh phishing: caught {(f(fresh) >= cut).sum()}/{len(fresh)}"
        print(line)


if __name__ == "__main__":
    main()