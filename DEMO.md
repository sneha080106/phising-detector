# Demo guide (about 4 minutes)

## Before you start
1. Run `python app.py` and open http://127.0.0.1:5000
2. Run every example once on your own computer. Do not open any of the test links.

## 1. Introduction (30 sec)
"Phishing links copy trusted names to steal passwords. My project reads the text
of a link and uses machine learning to judge whether it looks like phishing.
It never opens the link."

## 2. Safe link (20 sec)
Paste `https://www.bbc.com/news`
Expected: **Looks safe**, score 1.

## 3. Phishing link (60 sec)
Paste `http://paypal.com.verify-account.example.com/signin`
Expected: **Likely phishing**, score 100, with highlighted parts.

"It starts with paypal.com, but the real domain is at the end: example.com.
The red parts are what the model reacted to."

## 4. Message scanner (45 sec)
Open http://127.0.0.1:5000/message and paste:

    Your account is blocked. Verify now http://sbi-kyc-update.example.com/login
    News: https://www.bbc.com/news

Expected: 2 links checked, 1 flagged.

## 5. Limitation (30 sec)
On the same page paste:

    Your SBI account is blocked. Share the OTP you received to unblock it.

Expected: **No links found**.

"This is a scam, but it has no link, so my tool cannot judge it."

## 6. Results (45 sec)
Current model, cut-off 30, without the trusted list, measured 26 Dec 2026:

| Test | Result |
|---|---|
| Original test: phishing caught | 890 of 1,040 (about 86%) |
| Original test: safe links wrongly flagged | 287 of 9,936 (about 3%) |
| Fresh phishing links caught | 90 of 133 (about 68%) |
| Account pages wrongly flagged | 53 of 424 (about 12%) |

"It still misses about 1 in 3 fresh phishing links, so it needs regular new data."

Do not quote 96.6% accuracy, 87.5% precision or 74.7% recall for the app. Those
belong to the first model.

## Likely questions
**Which algorithm does the app use?**
Logistic Regression on character n-grams (3 to 5 letters, weighted with TF-IDF)
combined with 23 URL features such as length, dots and IP address.

**Why this one?**
In the first comparison of four models it had the best F1 score on validation
data. Later, adding URL features to it caught more phishing than the previous
model at the same validation false-alarm rate.

**What is TF-IDF?**
It gives more weight to patterns that are frequent in one link and rare across
all links.

**What are precision and recall?**
Precision: of the links flagged, how many really were phishing.
Recall: of all phishing links, how many were caught.

**Why not judge by accuracy?**
Most test links are safe. Calling everything safe would score about 90%.

**Why are http:// and www. removed?**
Most safe links in the first dataset had them, so the model could have used
that as a shortcut.

**Why is there a trusted list?**
The model wrongly flags some real sign-in pages. The list overrides it for a few
exact hosts.

**Is the cut-off of 30 unbiased?**
No. I compared cut-offs on the test files, so those numbers may be optimistic.

**What would you improve next?**
More recent phishing data, a bigger trusted list, domain age and certificate
checks, and a browser extension.