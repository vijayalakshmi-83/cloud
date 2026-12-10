import os
import secrets
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# Load secret key from environment variables (never hardcode in production)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
# Cap incoming request payload sizes to prevent memory exhaustion
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB

# Sample data covering Cloud Services and Security Measures
items = [
    {
        "id": 1,
        "category": "Cloud Service",
        "title": "Managed Compute & Auto-Scaling",
        "detail": "Run Python apps behind a WSGI server (e.g., Gunicorn) on managed containers or PaaS with TLS termination.",
        "implemented": True,
    },
    {
        "id": 2,
        "category": "Cloud Service",
        "title": "Managed PostgreSQL & Secrets Manager",
        "detail": "Persist data outside ephemeral containers and inject credentials via encrypted environment variables.",
        "implemented": True,
    },
    {
        "id": 3,
        "category": "Security Measure",
        "title": "Enforce HTTPS & Security Headers",
        "detail": "Use HSTS, X-Content-Type-Options, X-Frame-Options, and Content-Security-Policy to block clickjacking and MIME sniffing.",
        "implemented": True,
    },
    {
        "id": 4,
        "category": "Security Measure",
        "title": "XSS & Injection Prevention",
        "detail": "Escape output in templates, use safe DOM APIs in JS, and use parameterized SQL queries.",
        "implemented": False,
    },
]

ALLOWED_CATEGORIES = {"Cloud Service", "Security Measure"}


# Apply defensive HTTP security headers to every response
@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline';"
    )
    return response


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/items", methods=["GET"])
def get_items():
    category = request.args.get("category")
    if category and category in ALLOWED_CATEGORIES:
        filtered = [item for item in items if item["category"] == category]
        return jsonify(filtered)
    return jsonify(items)


@app.route("/api/items", methods=["POST"])
def add_item():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    category = str(data.get("category", "")).strip()
    title = str(data.get("title", "")).strip()
    detail = str(data.get("detail", "")).strip()

    # Server-side input validation
    if category not in ALLOWED_CATEGORIES:
        return jsonify({"error": "Category must be 'Cloud Service' or 'Security Measure'"}), 400
    if not title or len(title) > 100:
        return jsonify({"error": "Title is required (max 100 chars)"}), 400
    if not detail or len(detail) > 300:
        return jsonify({"error": "Detail is required (max 300 chars)"}), 400

    new_item = {
        "id": items[-1]["id"] + 1 if items else 1,
        "category": category,
        "title": title,
        "detail": detail,
        "implemented": False,
    }
    items.append(new_item)
    return jsonify(new_item), 201


@app.route("/api/items/<int:item_id>/toggle", methods=["PATCH"])
def toggle_item(item_id):
    for item in items:
        if item["id"] == item_id:
            item["implemented"] = not item["implemented"]
            return jsonify(item), 200
    return jsonify({"error": "Item not found"}), 404


if __name__ == "__main__":
    # Never leave debug=True enabled in production; control via environment variable
    is_debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=is_debug)