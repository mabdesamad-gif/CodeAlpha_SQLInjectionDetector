from flask import Flask, request, jsonify, render_template, session
import os
from dotenv import load_dotenv
from models import (
    init_db, register_user, login_user_secure,
    login_user_vulnerable, log_attack, get_attack_logs, detect_sqli
)
from crypto_utils import encrypt_data, decrypt_data

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "fallback-secret")

CAPABILITY_CODE = os.getenv("CAPABILITY_CODE", "CODEALPHA-SECURE-2024")

# ─── Initialiser la DB au démarrage ──────────────────────────────────────────
with app.app_context():
    init_db()

# ─── Middleware : vérifier le Capability Code ─────────────────────────────────
def require_capability(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        code = request.headers.get("X-Capability-Code") or request.args.get("capability_code")
        if code != CAPABILITY_CODE:
            return jsonify({
                "error": "❌ Accès refusé — Capability Code invalide",
                "hint": "Fournissez X-Capability-Code dans les headers"
            }), 403
        return f(*args, **kwargs)
    return decorated

# ─── Pages HTML ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/demo")
def demo():
    return render_template("demo.html")

@app.route("/logs")
def logs():
    return render_template("logs.html")

# ─── API : Register ──────────────────────────────────────────────────────────
@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")
    email = data.get("email", "")

    if not username or not password or not email:
        return jsonify({"success": False, "message": "Tous les champs sont requis"}), 400

    # Layer 2 : Détection SQLi sur les inputs
    for field_name, field_value in [("username", username), ("email", email)]:
        is_sqli, pattern = detect_sqli(field_value)
        if is_sqli:
            log_attack(request.remote_addr, field_value, f"SQLi in {field_name}", True)
            return jsonify({
                "success": False,
                "message": f"⚠️ Tentative SQLi détectée dans '{field_name}' !",
                "pattern_detected": pattern,
                "layer": "Layer 2 — Pattern Detection"
            }), 400

    result = register_user(username, password, email)
    return jsonify(result)

# ─── API : Login Sécurisé ────────────────────────────────────────────────────
@app.route("/api/login/secure", methods=["POST"])
def api_login_secure():
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")

    # Layer 2 : Détection SQLi
    is_sqli, pattern = detect_sqli(username)
    if is_sqli:
        log_attack(request.remote_addr, username, "SQLi in username", True)
        return jsonify({
            "success": False,
            "message": "⚠️ Tentative SQLi détectée et bloquée !",
            "pattern_detected": pattern,
            "layer": "Layer 2 — Pattern Detection"
        }), 400

    # Layer 1 : Parameterized Query
    result = login_user_secure(username, password)
    result["layer"] = "Layer 1 — Parameterized Query"
    return jsonify(result)

# ─── API : Login Vulnérable (démo) ───────────────────────────────────────────
@app.route("/api/login/vulnerable", methods=["POST"])
@require_capability
def api_login_vulnerable():
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")

    # Logger la tentative
    is_sqli, pattern = detect_sqli(username)
    if is_sqli:
        log_attack(request.remote_addr, username, "SQLi Demo — NOT blocked", False)

    result = login_user_vulnerable(username, password)
    result["warning"] = "⚠️ Cette route est VOLONTAIREMENT vulnérable — démo uniquement"
    return jsonify(result)

# ─── API : Logs d'attaques ───────────────────────────────────────────────────
@app.route("/api/logs", methods=["GET"])
@require_capability
def api_logs():
    logs = get_attack_logs()
    logs_list = []
    for log in logs:
        logs_list.append({
            "id": log[0],
            "ip": log[1],
            "input": log[2],
            "attack_type": log[3],
            "blocked": log[4],
            "timestamp": str(log[5])
        })
    return jsonify({"logs": logs_list})

# ─── API : Encrypt/Decrypt démo ──────────────────────────────────────────────
@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    data = request.get_json()
    text = data.get("text", "")
    if not text:
        return jsonify({"error": "Texte requis"}), 400
    encrypted = encrypt_data(text)
    return jsonify({
        "original": text,
        "encrypted": encrypted,
        "algorithm": "AES-256-CBC",
        "layer": "Layer 2 — AES-256 Encryption"
    })

@app.route("/api/decrypt", methods=["POST"])
@require_capability
def api_decrypt():
    data = request.get_json()
    text = data.get("text", "")
    if not text:
        return jsonify({"error": "Texte requis"}), 400
    decrypted = decrypt_data(text)
    return jsonify({
        "encrypted": text,
        "decrypted": decrypted
    })

if __name__ == "__main__":
    app.run(debug=True)