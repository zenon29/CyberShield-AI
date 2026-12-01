from urllib import response

from dotenv import load_dotenv

import os
import requests
from urllib.parse import urlparse
import ipaddress
import re
from flask import Flask, jsonify, request, send_from_directory
from pathlib import Path
import joblib
load_dotenv()
app = Flask(__name__)

# Project directory
BASE_DIR = Path(__file__).resolve().parent

# Load trained ML model
MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"
model = joblib.load(MODEL_PATH)



# Serve the existing CyberShield frontend
@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/<path:filename>")
def frontend_files(filename):
    allowed_files = {"style.css", "script.js"}

    if filename not in allowed_files:
        return jsonify({"error": "File not found"}), 404

    return send_from_directory(BASE_DIR, filename)


# Backend health check
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "application": "CyberShield AI",
        "backend": "Flask",
        "message": "Backend connected successfully"
    })


# URL analysis endpoint (AI integration comes later)

@app.route("/api/analyze/url", methods=["POST"])
def analyze_url():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "Please provide a URL"}), 400

    if len(url) > 2048:
        return jsonify({"error": "URL is too long"}), 400

    if not re.match(r"^https?://", url, re.IGNORECASE):
        return jsonify({"error": "Only HTTP and HTTPS URLs are supported"}), 400

    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        return jsonify({"error": "Invalid URL hostname"}), 400

    score = 0
    findings = []

    def add(points, finding):
        nonlocal score
        score += points
        findings.append(finding)

    # Existing HTTPS check
    if parsed.scheme.lower() != "https":
        add(15, "The URL does not use HTTPS encryption.")

    # Existing IP address check
    try:
        ipaddress.ip_address(hostname)
        add(25, "The URL uses an IP address instead of a conventional domain.")
    except ValueError:
        pass

    # Existing shortener check
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "goo.gl", "cutt.ly", "is.gd"
    ]

    if any(hostname.lower() == domain or hostname.lower().endswith("." + domain)
           for domain in shorteners):
        add(20, "The URL uses a known link-shortening service.")

    # Existing suspicious wording check
    suspicious_words = [
        "login", "verify", "account", "secure",
        "update", "password", "banking", "confirm"
    ]

    combined = (hostname + parsed.path).lower()

    matched_words = [
        word for word in suspicious_words if word in combined
    ]

    if matched_words:
        add(10, "The URL contains account-related or verification-related wording.")

    # Existing subdomain check
    if len(hostname.split(".")) > 4:
        add(15, "The hostname contains an unusually large number of subdomains.")

    # Existing URL length check
    if len(url) > 100:
        add(10, "The URL is unusually long.")

    # Existing @ symbol check
    if "@" in url:
        add(20, "The URL contains an @ symbol, which can obscure the intended destination.")

    # Google Safe Browsing reputation check
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    print("API key loaded:", bool(api_key))

    threat_intelligence = {
        "provider": "Google Safe Browsing",
        "status": "unavailable",
        "threats": []
    }

    if api_key:
        print("Safe Browsing API key loaded:", bool(api_key))
        try:
            response = requests.post(
                "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                params={"key": api_key},
                json={
                    "client": {
                        "clientId": "cybershield-ai",
                        "clientVersion": "1.0"
                    },
                    "threatInfo": {
                        "threatTypes": [
                            "MALWARE",
                            "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"
                        ],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}]
                    }
                },
                timeout=8
            )

            response.raise_for_status()
            result = response.json()
            threats = result.get("matches", [])
            print("Google Safe Browsing HTTP status:", response.status_code)

            if not threats:
                threat_intelligence["status"] = "no_match"
                print("Google Safe Browsing: No known threats matched.")

            if threats:
                threat_types = sorted({
                    threat["threatType"]
                    for threat in threats
                    if "threatType" in threat
                })

                threat_intelligence = {
                    "provider": "Google Safe Browsing",
                    "status": "unsafe",
                    "threats": threat_types
                }

                score = 100
                findings.append(
                    "Google Safe Browsing identified this URL as a known threat."
                )

        except requests.HTTPError as e:
            print("Google Safe Browsing HTTP error:", e.response.status_code)
            print("Google response:", e.response.text)
            threat_intelligence["status"] = "error"
        except requests.RequestException as e:
            print("Google Safe Browsing connection error:", str(e))
            threat_intelligence["status"] = "error"
        except ValueError:
            threat_intelligence["status"] = "error"

    else:
        threat_intelligence["status"] = "not_configured"

    # Final risk classification
    score = min(score, 100)

    if score >= 60:
        classification = "High Risk"
    elif score >= 30:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"

    return jsonify({
        "status": "success",
        "url": url,
        "score": score,
        "classification": classification,
        "findings": findings,
        "analysis_type": "Static analysis + Google Safe Browsing",
        "threat_intelligence": threat_intelligence,
        "warning": (
            "A URL not found in Google's database is not guaranteed safe. "
            "The reputation check may be unavailable if the API cannot be reached."
        )
    })

# Message analysis endpoint (AI integration comes later)
@app.route("/api/analyze/message", methods=["POST"])
def analyze_message():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "").strip()

    if not message:
        return jsonify({"error": "Please provide a message"}), 400

    return jsonify({
        "status": "received",
        "message_length": len(message),
        "result": "Message received by CyberShield backend"
    })


# Machine Learning phishing prediction endpoint
@app.route("/api/predict/phishing", methods=["POST"])
def predict_phishing():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "").strip()

    if not message:
        return jsonify({"error": "Message cannot be empty"}), 400

    if len(message) > 10000:
        return jsonify({"error": "Message is too long"}), 400

    prediction = int(model.predict([message])[0])

    probabilities = model.predict_proba([message])[0]
    confidence = float(max(probabilities)) * 100

    return jsonify({
        "prediction": "phishing" if prediction == 1 else "legitimate",
        "confidence": round(confidence, 2),
        "model": "TF-IDF + Logistic Regression",
        "warning": "Educational model. Not a definitive security verdict."
    })

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
