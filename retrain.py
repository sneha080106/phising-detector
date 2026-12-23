"""Step 2: retrain on the step 1 data and compare with the current model.

Saves model_v2.joblib. It does NOT overwrite model.joblib.
"""
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer

from features import split_url
from train import normalise_all, score, site_of, split, to_table

TESTS = ["test_original", "test_new_phishing", "test_account_pages"]


def read(name):
    return pd.read_csv(f"data/step1/{name}.csv")


def ngram(C):
    return make_pipeline(
        FunctionTransformer(normalise_all),
        TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3,
                        max_features=100_000, sublinear_tf=True),
        LogisticRegression(C=C, max_iter=3000, class_weight="balanced"))


def report(title, model):
    print(f"\n{title}")
    for name in TESTS:
        df = read(name)
        flag = pd.Series(model.predict(df.url.tolist()), index=df.index)
        bare = df.url.map(lambda u: len(split_url(u)[1]) <= 1)
        for label, word in [(1, "caught"), (0, "false alarms")]:
            rows = df.label == label
            if rows.any():
                b = rows & bare
                print(f"  {name:19s} {word:12s} {flag[rows].sum():4d}/{rows.sum():<5d}"
                      f" (bare domains only: {flag[b].sum()}/{b.sum()})")


def main():
    data = read("train")
    data["site"] = data.url.map(site_of)
    train, valid = split(data, 0.20)

    models = {
        "ngram C=1": ngram(1), "ngram C=5": ngram(5), "ngram C=20": ngram(20),
        "random forest": make_pipeline(
            FunctionTransformer(to_table),
            RandomForestClassifier(n_estimators=150, min_samples_leaf=3,
                                   class_weight="balanced", random_state=42, n_jobs=-1)),
    }
    f1 = {}
    for name, model in models.items():
        model.fit(train.url.tolist(), train.label)
        s = score(model, valid)
        f1[name] = s["f1"]
        print(f"{name:14s}" + "  ".join(f"{k}={v:.3f}" for k, v in s.items()))

    best = max(f1, key=f1.get)  # chosen on validation, not on the tests
    print("Chosen:", best)
    report("CURRENT model", joblib.load("model.joblib")["model"])
    report("NEW model", models[best])
    joblib.dump({"name": best, "model": models[best]}, "model_v2.joblib", compress=3)


if __name__ == "__main__":
    main()
