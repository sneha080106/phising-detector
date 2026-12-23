"""Step 1: collect newer data and build clean url,label files (1 = phishing).

The links are only read as text. None of them is opened.
"""
import json
import urllib.request
from datetime import date
from pathlib import Path

import pandas as pd

from features import normalise, split_url
from train import DATA_FILE, site_of, split

SOURCES = {
    "openphish.txt": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "popular.csv.gz": "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz",
    "account_pages.json": "https://raw.githubusercontent.com/apple/password-manager-resources/main/quirks/change-password-URLs.json",
}
RAW, OUT = Path("data/raw"), Path("data/step1")


def table(urls, label):
    df = pd.DataFrame({"url": [u.strip() for u in urls if u.strip()], "label": label})
    df = df[~df.url.map(normalise).duplicated()]
    return df.assign(site=df.url.map(site_of))


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, url in SOURCES.items():
        if not (RAW / name).exists():
            urllib.request.urlretrieve(url, RAW / name)

    old = pd.read_excel(DATA_FILE).rename(columns={"URLs": "url", "Labels": "label"})
    old["url"] = old.url.astype(str)
    old = old[~old.url.map(normalise).duplicated()]
    old["site"] = old.url.map(site_of)
    old_train, old_test = split(old, 0.20)  # same split as train.py

    phish = table((RAW / "openphish.txt").read_text().splitlines(), 1)
    account = table(json.loads((RAW / "account_pages.json").read_text()).values(), 0)
    popular = pd.read_csv(RAW / "popular.csv.gz")
    popular = table(popular[popular["rank"] <= 10000].origin, 0)

    # anything the old model saw, or the old test uses, is not "fresh"
    seen = set(old.url.map(normalise))
    phish = phish[~phish.url.map(normalise).isin(seen) & ~phish.site.isin(old_test.site)]
    account = account[~account.site.isin(old.site)]

    # half for training, half held back; no website on both sides
    phish_train, phish_held = split(phish, 0.50)
    account_train, account_held = split(account, 0.50)

    held_sites = set(old_test.site) | set(phish_held.site) | set(account_held.site)
    popular = popular[~popular.site.isin(held_sites)
                      & ~popular.site.isin(phish.site)
                      & ~popular.url.map(normalise).isin(seen)]

    train = pd.concat([old_train, phish_train, account_train, popular])
    train = train[~train.site.isin(held_sites)]
    train = train[~train.url.map(normalise).duplicated()]

    files = {"train": train, "test_original": old_test,
             "test_new_phishing": phish_held, "test_account_pages": account_held}
    for name, df in files.items():
        df[["url", "label"]].to_csv(OUT / f"{name}.csv", index=False)
        print(f"{name:20s} total={len(df):6d} phishing={int(df.label.sum()):5d}")
    print("added to training: popular", len(popular), "| account pages",
          len(account_train), "| new phishing", len(phish_train))

    for name, df in files.items():
        for other in files:
            if name == "train" and other != "train":
                assert not set(df.site) & set(files[other].site), other

    path = train.url.map(lambda u: len(split_url(u)[1]) > 1)
    print("share with a path:", path.groupby(train.label).mean().round(2).to_dict())
    print("collected on", date.today())


if __name__ == "__main__":
    main()
