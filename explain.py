"""Show which parts of a link pushed the phishing score up."""
from features import normalise


def highlight(model, url: str) -> list:
    """Split the cleaned link into (text, is_risky) pieces.

    Works for the character n-gram model. Returns [] for other models.
    """
    steps = getattr(model, "named_steps", {})
    vectorizer = steps.get("tfidfvectorizer")
    union = steps.get("featureunion")
    if union is not None:  # combined model: the n-gram part comes first
        vectorizer = union.transformer_list[0][1].named_steps["tfidfvectorizer"]
    classifier = steps.get("logisticregression")
    if vectorizer is None or classifier is None:
        return []

    text = normalise(url)
    low = text.lower()
    if not text or len(low) != len(text):
        return []

    # each pattern's effect = its weight in this link x what the model learnt
    row = vectorizer.transform([text])
    effect = {i: v * classifier.coef_[0][i] for i, v in zip(row.indices, row.data)}

    # share each pattern's effect between the letters it covers
    heat = [0.0] * len(text)
    shortest, longest = vectorizer.ngram_range
    for n in range(shortest, longest + 1):
        grams = [low[i:i + n] for i in range(len(low) - n + 1)]
        for start, gram in enumerate(grams):
            index = vectorizer.vocabulary_.get(gram)
            if index in effect:
                share = effect[index] / (n * grams.count(gram))
                for j in range(start, start + n):
                    heat[j] += share

    top = max(heat)
    risky = [top > 0 and h >= 0.35 * top for h in heat]

    pieces = []
    for char, flag in zip(text, risky):
        if pieces and pieces[-1][1] == flag:
            pieces[-1][0] += char
        else:
            pieces.append([char, flag])
    return [(piece, flag) for piece, flag in pieces]