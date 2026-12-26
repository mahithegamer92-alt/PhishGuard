from flask import Flask, render_template, request
from urllib.parse import urlparse
from collections import Counter
from math import log2
import ipaddress
import joblib
import os

app = Flask(__name__)
ARTIFACT = os.path.join(os.path.dirname(__file__), "model.joblib")
bundle = joblib.load(ARTIFACT) if os.path.exists(ARTIFACT) else None
SUSPICIOUS_WORDS = ("login","verify","account","update","secure","bank","paypal","signin",
                    "password","confirm","wallet","webscr","credential","support")
SHORTENERS = ("bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","adf.ly","tiny.cc","rb.gy")

def extract_features(raw):
    s = str(raw).strip()
    candidate = s if "://" in s else "http://" + s
    try:
        parsed = urlparse(candidate)
        host, path, query, scheme = parsed.hostname or "", parsed.path or "", parsed.query or "", parsed.scheme.lower()
    except Exception:
        host, path, query, scheme = "", "", "", ""
    digits = sum(c.isdigit() for c in s)
    entropy = 0.0
    if host:
        counts = Counter(host.lower())
        n = len(host)
        entropy = -sum((v/n) * log2(v/n) for v in counts.values())
    try:
        ipaddress.ip_address(host)
        ip_flag = 1
    except ValueError:
        ip_flag = 0
    lower = s.lower()
    parts = host.split(".") if host else []
    return [[
        len(s), len(host), len(path), len(query), s.count("."), s.count("-"),
        s.count("@"), s.count("?"), s.count("="), s.count("_"), s.count("%"),
        digits, digits/max(len(s), 1), max(len(parts)-2, 0), ip_flag,
        int(scheme == "https"), int(any(w in lower for w in SUSPICIOUS_WORDS)),
        int(any(w in lower for w in SHORTENERS)), int("//" in path), entropy
    ]]

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    entered_url = ""
    error = None
    if request.method == "POST":
        entered_url = request.form.get("url", "").strip()
        if not entered_url:
            error = "Enter a website URL first."
        elif len(entered_url) > 2048:
            error = "Please enter a URL shorter than 2,048 characters."
        elif not bundle:
            error = "Model file missing. Run train_model.py first."
        else:
            try:
                row = extract_features(entered_url)
                model = bundle["model"]
                prediction = int(model.predict(row)[0])
                probabilities = model.predict_proba(row)[0]
                risk = float(probabilities[1])
                result = {
                    "label": "Potential phishing" if prediction == 1 else "Likely legitimate",
                    "class": "danger" if prediction == 1 else "safe",
                    "risk": round(risk * 100, 1),
                    "note": ("Treat this URL as suspicious. Do not enter passwords, payment details, or verification codes."
                             if prediction == 1 else
                             "The model did not flag this URL, but that does not prove it is safe.")
                }
            except Exception:
                error = "Could not analyze this input. Check the URL and try again."
    return render_template("index.html", result=result, entered_url=entered_url, error=error)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
