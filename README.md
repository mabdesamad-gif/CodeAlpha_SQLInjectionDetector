---

## 🔐 Double-Layer Security

### Layer 1 — Parameterized Queries
User input is treated as pure text, never as SQL code.
```python
cur.execute(
    "SELECT * FROM users WHERE username = %s",
    (username,)
)
```

### Layer 2 — Pattern Detection + AES-256
Input is scanned for 14 known SQLi patterns before reaching the database.
```python
sqli_patterns = [
    "' OR '1'='1", "'; DROP TABLE", "' UNION SELECT",
    "admin'--", "1=1", "--", "/*", ...
]
```

---

## 🗝️ Capability Code

Sensitive routes require the `X-Capability-Code` header:

```bash
curl -X POST https://codealpha-sqlinjectiondetector.onrender.com/api/login/vulnerable \
  -H "X-Capability-Code: CODEALPHA-SECURE-2024" \
  -H "Content-Type: application/json" \
  -d '{"username": "admin'\''--", "password": "test"}'
```

Without the code → `403 Access Denied`

---

## 🔑 AES-256 Encryption Demo

```bash
curl -X POST https://codealpha-sqlinjectiondetector.onrender.com/api/encrypt \
  -H "Content-Type: application/json" \
  -d '{"text": "test@gmail.com"}'
```

Response:
```json
{
  "original": "test@gmail.com",
  "encrypted": "fwgOHv0aRVBOD3yU7CXC50ksFnggKXXn...",
  "algorithm": "AES-256-CBC",
  "layer": "Layer 2 — AES-256 Encryption"
}
```

---

## 🛠️ Tech Stack

| Technology | Usage |
|---|---|
| **Python Flask** | Backend web framework |
| **PostgreSQL** | Database |
| **Supabase** | Cloud database hosting |
| **cryptography** | AES-256-CBC encryption |
| **psycopg2** | PostgreSQL connector |
| **Render** | Cloud deployment |

---

## 📁 Project Structure
CodeAlpha_SQLInjectionDetector/

├── app.py              # Flask routes & API

├── models.py           # DB models & SQLi detection

├── crypto_utils.py     # AES-256 encryption module

├── templates/

│   ├── index.html      # Home page

│   ├── demo.html       # SQLi demo page

│   └── logs.html       # Attack logs page

├── .env                # Environment variables (not committed)

├── requirements.txt    # Python dependencies

└── render.yaml         # Render deployment config

---

## 🚀 Run Locally

```bash
# Clone the repo
git clone https://github.com/mabdesamad-gif/CodeAlpha_SQLInjectionDetector.git
cd CodeAlpha_SQLInjectionDetector

# Create virtual environment
python -m venv venv
source venv/Scripts/activate  # Windows Git Bash

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your Supabase credentials

# Run
python app.py
```

---

## 🌍 Environment Variables

```env
DATABASE_URL=postgresql://user:password@host:5432/dbname
SECRET_KEY=your-secret-key
AES_KEY=your-32-char-aes-key
CAPABILITY_CODE=CODEALPHA-SECURE-2024
```

---

## 📄 License

This project was built as part of the **CodeAlpha Internship Program — Task 2**.

---

Made with ❤️ by [mabdesamad-gif](https://github.com/mabdesamad-gif)
