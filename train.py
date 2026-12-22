"""Train several models, compare them and save the best one."""
import json
import urllib.request
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from features import extract, normalise, split_url

DATA_URL = ("https://raw.githubusercontent.com/ESDAUNG/PhishDataset/main/"
            "data_imbal%20-%2055000.xlsx")
DATA_FILE = Path("data/phishing_urls.xlsx")


def to_table(urls):
    return pd.DataFrame([extract(u) for u in urls])


def normalise_all(urls):
    return [normalise(u) for u in urls]


def site_of(url):
    """Rough site name, so one site never appears in both train and test."""
    host = split_url(url)[0]
    parts = host.split(".")
    n = 3 if len(parts) > 2 and len(parts[-2]) <= 3 else 2
    return ".".join(parts[-n:])


def split(df, size, seed=42):
    a, b = next(GroupShuffleSplit(1, test_size=size, random_state=seed)
                .split(df, groups=df.site))
    return df.iloc[a], df.iloc[b]


def score(model, df):
    pred = model.predict(df.url.tolist())
    return {"accuracy": accuracy_score(df.label, pred),
            "precision": precision_score(df.label, pred),
            "recall": recall_score(df.label, pred),
            "f1": f1_score(df.label, pred)}


def main():
    if not DATA_FILE.exists():
        DATA_FILE.parent.mkdir(exist_ok=True)
        print("Downloading dataset...")
        urllib.request.urlretrieve(DATA_URL, DATA_FILE)

    df = pd.read_excel(DATA_FILE).rename(columns={"URLs": "url", "Labels": "label"})
    df["url"] = df.url.astype(str)
    df = df[~df.url.map(normalise).duplicated()]
    df["site"] = df.url.map(site_of)
    print(f"{len(df)} URLs, {int(df.label.sum())} phishing")

    rest, test = split(df, 0.20)
    train, valid = split(rest, 0.20)

    def features_model(*steps):
        return make_pipeline(FunctionTransformer(to_table), *steps)

    models = {
        "Logistic Regression": features_model(
            StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
        "Random Forest": features_model(
            RandomForestClassifier(n_estimators=150, min_samples_leaf=3,
                                   class_weight="balanced", random_state=42, n_jobs=-1)),
        "Gradient Boosting": features_model(
            HistGradientBoostingClassifier(class_weight="balanced", random_state=42)),
        "Character n-grams + Logistic Regression": make_pipeline(
            FunctionTransformer(normalise_all),
            TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3,
                            max_features=100_000, sublinear_tf=True),
            LogisticRegression(C=5, max_iter=2000, class_weight="balanced")),
    }

    results = {}
    for name, model in models.items():
        model.fit(train.url.tolist(), train.label)
        results[name] = score(model, valid)
        print(f"{name:42s}" + "  ".join(f"{k}={v:.3f}" for k, v in results[name].items()))

    best = max(results, key=lambda n: results[n]["f1"])
    final = score(models[best], test)  # test set is used only once, here
    tn, fp, fn, tp = confusion_matrix(test.label, models[best].predict(test.url.tolist())).ravel()
    print(f"\nBest on validation: {best}")
    print("Test:", {k: round(v, 3) for k, v in final.items()})
    print(f"Test counts: safe-correct={tn} false-alarms={fp} missed={fn} caught={tp}")

    joblib.dump({"name": best, "model": models[best]}, "model.joblib", compress=3)
    Path("results.json").write_text(json.dumps(
        {"validation": results, "best": best, "test": final,
         "test_counts": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}, indent=2))


if __name__ == "__main__":
    # import from the module so the saved model can be loaded by other scripts
    import train
    train.main()
