import psycopg2
import os
from dotenv import load_dotenv
from crypto_utils import encrypt_data, decrypt_data, hash_password, verify_password

load_dotenv()

def get_db():
    """Connexion à PostgreSQL Supabase"""
    conn = psycopg2.connect(os.getenv("DATABASE_URL"))
    return conn

def init_db():
    """Créer les tables si elles n'existent pas"""
    conn = get_db()
    cur = conn.cursor()
    
    # Table users — données chiffrées en AES-256
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(255) UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Table attack_logs — pour logger les tentatives SQLi
    cur.execute("""
        CREATE TABLE IF NOT EXISTS attack_logs (
            id SERIAL PRIMARY KEY,
            ip_address VARCHAR(50),
            input_received TEXT,
            attack_type VARCHAR(100),
            blocked BOOLEAN DEFAULT TRUE,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    conn.commit()
    cur.close()
    conn.close()
    print("✅ Tables créées avec succès")

# ─── LAYER 1 : Parameterized Queries (protection SQLi) ───────────────────────

def register_user(username, password, email):
    """Enregistre un user avec données chiffrées — requête paramétrique"""
    conn = get_db()
    cur = conn.cursor()
    try:
        encrypted_email = encrypt_data(email)
        hashed_pwd = hash_password(password)
        
        # ✅ Parameterized query — impossible d'injecter
        cur.execute(
            "INSERT INTO users (username, password_hash, email) VALUES (%s, %s, %s)",
            (username, hashed_pwd, encrypted_email)
        )
        conn.commit()
        return {"success": True, "message": "Utilisateur créé avec succès"}
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        return {"success": False, "message": "Username déjà utilisé"}
    except Exception as e:
        conn.rollback()
        return {"success": False, "message": str(e)}
    finally:
        cur.close()
        conn.close()

def login_user_secure(username, password):
    """Login sécurisé avec parameterized query — Layer 1"""
    conn = get_db()
    cur = conn.cursor()
    try:
        # ✅ Parameterized query — SQLi impossible
        cur.execute(
            "SELECT id, username, password_hash, email FROM users WHERE username = %s",
            (username,)
        )
        user = cur.fetchone()
        if user and verify_password(password, user[2]):
            decrypted_email = decrypt_data(user[3])
            return {
                "success": True,
                "user": {
                    "id": user[0],
                    "username": user[1],
                    "email": decrypted_email
                }
            }
        return {"success": False, "message": "Identifiants incorrects"}
    finally:
        cur.close()
        conn.close()

def login_user_vulnerable(username, password):
    """Login VULNÉRABLE — pour démo SQLi uniquement ⚠️"""
    conn = get_db()
    cur = conn.cursor()
    try:
        # ❌ Concaténation directe — vulnérable à SQLi
        query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{password}'"
        cur.execute(query)
        user = cur.fetchone()
        return {
            "success": user is not None,
            "query_used": query,
            "user": user
        }
    except Exception as e:
        return {
            "success": False,
            "query_used": query,
            "error": str(e)
        }
    finally:
        cur.close()
        conn.close()

def log_attack(ip_address, input_received, attack_type, blocked=True):
    """Logger une tentative d'attaque SQLi"""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO attack_logs (ip_address, input_received, attack_type, blocked) VALUES (%s, %s, %s, %s)",
            (ip_address, input_received, attack_type, blocked)
        )
        conn.commit()
    finally:
        cur.close()
        conn.close()

def get_attack_logs():
    """Récupérer tous les logs d'attaques"""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM attack_logs ORDER BY timestamp DESC LIMIT 50")
        return cur.fetchall()
    finally:
        cur.close()
        conn.close()

def detect_sqli(input_text):
    """Détecter les patterns SQLi dans l'input — Layer 2"""
    sqli_patterns = [
        "' OR '1'='1",
        "' OR 1=1",
        "'; DROP TABLE",
        "' UNION SELECT",
        "--",
        "/*",
        "xp_",
        "EXEC(",
        "SELECT *",
        "INSERT INTO",
        "DELETE FROM",
        "' OR 'x'='x",
        "admin'--",
        "1=1",
    ]
    input_upper = input_text.upper()
    for pattern in sqli_patterns:
        if pattern.upper() in input_upper:
            return True, pattern
    return False, None