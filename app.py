"""Web page for the detector: python app.py, then open http://127.0.0.1:5000"""
from flask import Flask, render_template_string, request

from predict import bundle, check
from scanner import find_links

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200_000

TOP = """<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phishing Detector</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px}
 input,textarea{width:100%;box-sizing:border-box;padding:12px;font-size:16px;font-family:inherit}
 button{margin-top:10px;padding:10px 20px;font-size:16px;cursor:pointer}
 .card{margin-top:24px;padding:16px;border-radius:10px;border:2px solid;overflow-wrap:anywhere}
 .safe{border-color:#2e7d32}.warn{border-color:#b26a00}.bad{border-color:#c62828}
 small{color:#777}
 mark{background:#ffd5d5;color:#8a0000}
 .link{font-family:monospace;font-size:15px}
</style>
<p><a href="/">Check a link</a> | <a href="/message">Scan an email or SMS</a></p>
"""

CARD = """
<div class="card {{ {'Looks safe':'safe','Known site':'safe','Suspicious':'warn'}.get(r.verdict,'bad') }}">
 <h2>{{ r.verdict }}</h2>
 {% if many %}<p class="link">{{ r.url }}</p>{% endif %}
 {% if r.verdict == 'Known site' %}<p>This exact host is on the trusted list.</p>{% endif %}
 <p>Model phishing score: {{ '%.0f'|format(r.score*100) }} / 100</p>
 {% if r.parts %}
 <p>Parts that raised the score:</p>
 <p class="link">{% for text, risky in r.parts %}{% if risky %}<mark>{{ text }}</mark>{% else %}{{ text }}{% endif %}{% endfor %}</p>
 {% endif %}
 {% if r.signs %}<ul>{% for s in r.signs %}<li>{{ s }}</li>{% endfor %}</ul>{% endif %}
</div>
"""

BOTTOM = """
<p><small>Model: {{ name }}. It reads only the text of a link, so it can be wrong.</small></p>
"""

HOME = TOP + """
<h1>Phishing URL Detector</h1>
<form method="post">
 <input name="url" placeholder="Paste a link to check" value="{{ url }}" required maxlength="2000">
 <button>Check</button>
</form>
{% if r %}""" + CARD + "{% endif %}" + BOTTOM

MESSAGE = TOP + """
<h1>Email / SMS Scanner</h1>
<form method="post" action="/message">
 <textarea name="message" rows="8" placeholder="Paste the whole message" required maxlength="20000">
{{ message }}</textarea>
 <button>Scan</button>
</form>
{% if scanned %}
 {% if results %}
 <p><b>{{ results|length }} link(s) checked, {{ flagged }} flagged.</b></p>
 {% for r in results %}""" + CARD + """{% endfor %}
 {% else %}
 <p>No links found. This does not mean the message is safe.</p>
 {% endif %}
{% endif %}
""" + BOTTOM


@app.route("/", methods=["GET", "POST"])
def home():
    url = request.form.get("url", "").strip()[:2000]
    return render_template_string(HOME, url=url, r=check(url) if url else None,
                                  many=False, name=bundle["name"])


@app.route("/message", methods=["GET", "POST"])
def scan():
    message = request.form.get("message", "")[:20000]
    results = [check(link[:2000]) for link in find_links(message)]
    results.sort(key=lambda r: (r["verdict"] == "Known site", -r["score"]))
    flagged = sum(r["verdict"] in ("Suspicious", "Likely phishing") for r in results)
    return render_template_string(MESSAGE, message=message, results=results,
                                  flagged=flagged, scanned=bool(message.strip()),
                                  many=True, name=bundle["name"])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)