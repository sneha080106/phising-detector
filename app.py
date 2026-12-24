"""Web page for the detector: python app.py, then open http://127.0.0.1:5000"""
from flask import Flask, render_template_string, request

from predict import bundle, check

app = Flask(__name__)

PAGE = """<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phishing URL Detector</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px}
 input{width:100%;box-sizing:border-box;padding:12px;font-size:16px}
 button{margin-top:10px;padding:10px 20px;font-size:16px;cursor:pointer}
 .card{margin-top:24px;padding:16px;border-radius:10px;border:2px solid;overflow-wrap:anywhere}
 .safe{border-color:#2e7d32}.warn{border-color:#b26a00}.bad{border-color:#c62828}
 small{color:#777}
 mark{background:#ffd5d5;color:#8a0000}
 .link{font-family:monospace;font-size:15px}
</style>
<h1>Phishing URL Detector</h1>
<form method="post">
 <input name="url" placeholder="Paste a link to check" value="{{ url }}" required maxlength="2000">
 <button>Check</button>
</form>
{% if r %}
<div class="card {{ {'Looks safe':'safe','Known site':'safe','Suspicious':'warn'}.get(r.verdict,'bad') }}">
 <h2>{{ r.verdict }}</h2>
 {% if r.verdict == 'Known site' %}<p>This exact host is on the trusted list.</p>{% endif %}
 <p>Model phishing score: {{ '%.0f'|format(r.score*100) }} / 100</p>
 {% if r.parts %}
 <p>Parts that raised the score:</p>
 <p class="link">{% for text, risky in r.parts %}{% if risky %}<mark>{{ text }}</mark>{% else %}{{ text }}{% endif %}{% endfor %}</p>
 {% endif %}
 {% if r.signs %}<ul>{% for s in r.signs %}<li>{{ s }}</li>{% endfor %}</ul>{% endif %}
</div>
{% endif %}
<p><small>Model: {{ name }}. It reads only the text of the link, so it can be wrong.</small></p>
"""


@app.route("/", methods=["GET", "POST"])
def home():
    url = request.form.get("url", "").strip()[:2000]
    return render_template_string(PAGE, url=url, r=check(url) if url else None,
                                  name=bundle["name"])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)