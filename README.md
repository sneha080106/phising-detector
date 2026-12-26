# Phishing Website Detector (machine learning)

Paste a link and the model says whether it looks like phishing.
The link is only read as text and is never opened.

## Run it
    pip install -r requirements.txt
    python train.py          # downloads the data, trains, saves model.joblib
    python app.py            # open http://127.0.0.1:5000
    python predict.py http://example.com/login
    python test_detector.py

## How it works
1. **Data:** public list of labelled URLs from github.com/ESDAUNG/PhishDataset
   (54,754 after removing duplicates, 4,774 of them phishing). Check its terms
   before redistributing it.
2. **Cleaning:** `http(s)://` and `www.` are removed, so the model cannot use
   them as a shortcut (most safe URLs in this data had both).
3. **Features:** 23 hand-made URL features, or character n-grams (3 to 5 letters).
4. **Models:** Logistic Regression, Random Forest, Gradient Boosting, and
   character n-grams with Logistic Regression.
5. **Split:** train, validation and test never share a website.
6. **Trusted list:** exact matches of a few well-known hosts are not flagged.

## Results
Best model by validation F1: character n-grams + Logistic Regression.

Validation:

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Logistic Regression | 91.0% | 45.8% | 75.4% | 0.570 |
| Random Forest | 94.4% | 62.1% | 75.5% | 0.682 |
| Gradient Boosting | 92.1% | 49.8% | 80.9% | 0.617 |
| Char n-grams + LR | 96.5% | 80.2% | 74.4% | 0.772 |

Test (model only, without the trusted list, cut-off 0.5):
accuracy 96.6%, precision 87.5%, recall 74.7%, F1 0.806.
It caught 777 of 1,040 phishing links and raised 111 false alarms
on 9,936 safe ones.

Accuracy alone is misleading here: calling everything safe would already
score about 90%.

## Limitations
- About 1 in 4 phishing links in the test set was missed.
- Real login and shopping pages of sites not on the trusted list may be flagged.
- It looks only at the URL, not the page, domain age or certificate.
- The web page labels scores from 70% "Likely phishing" and from 30% "Suspicious".
  These cut-offs were chosen by hand.

## Ideas to extend
- Add more safe login pages to the training data
- Use a large popular-sites list instead of the small trusted list
- Add domain age (WHOIS) and certificate features
- Make a browser extension that calls the app

## Step 3: explaining the verdict
For Suspicious and Likely phishing links, the page highlights the parts that
raised the score (`explain.py`). This shows what the model reacted to, not proof
that a part is dangerous. "Suspicious" now starts at a score of 30.

## Step 4: email / SMS scanner
Open http://127.0.0.1:5000/message and paste a message. Up to 30 links are found
(`scanner.py`) and checked. Links without http:// or www. are found only for
common endings, so some may be missed.

## Combined model (current app model)
    python combine.py    # needs data/step1, saves model_v3.joblib

Character n-grams plus the 23 URL features, with Logistic Regression.
At cut-off 30, without the trusted list, measured 26 Dec 2026:

| Test | model_v2 | model_v3 |
|---|---|---|
| Original test: phishing caught (of 1,040) | 828 | 890 |
| Original test: false alarms (of 9,936) | 228 | 287 |
| Fresh feed links caught (of 133) | 68 | 90 |
| Account pages wrongly flagged (of 424) | 39 | 53 |

It catches more phishing and raises more false alarms. On the 195 earlier
"new phishing" links it catches 167, but 125 of those links come from one
website, so do not quote that figure. Highlighting covers only the character
patterns, not the URL features. Delete model_v3.joblib to go back.

## Step 1 and 2: newer data and retraining
    python prepare_data.py   # builds data/step1/
    python retrain.py        # saves model_v2.joblib, which the app then uses

Links flagged at score 40 or more (the earlier cut-off), measured on
23 Dec 2026, without the trusted list:

| Test | Old model | New model |
|---|---|---|
| Original test: phishing caught (of 1,040) | 835 | 775 |
| Original test: false alarms (of 9,936) | 174 | 154 |
| New phishing caught (of 195) | 81 | 62 |
| Account pages: false alarms (of 424) | 132 | 27 |

The new model raises far fewer false alarms but catches less phishing at the
same cut-off. Cut-off comparisons were looked at on the test files, so treat
them as optimistic. Delete model_v2.joblib to go back to the old model.
The OpenPhish free feed is for non-commercial use.

The app now flags from 30. New model at that cut-off: 828 of 1,040 original
phishing caught, 228 of 9,936 false alarms, 84 of 195 new phishing caught,
39 of 424 account pages wrongly flagged.