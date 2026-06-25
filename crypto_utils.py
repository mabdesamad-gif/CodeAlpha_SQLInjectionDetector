import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from dotenv import load_dotenv

load_dotenv()

def get_aes_key():
    """Génère ou récupère la clé AES-256 (32 bytes)"""
    key = os.getenv("AES_KEY", "")
    if len(key) < 32:
        # Génère une clé aléatoire si pas définie
        key = base64.urlsafe_b64encode(os.urandom(32)).decode()[:32]
    return key.encode()[:32]

def encrypt_data(plain_text: str) -> str:
    """Chiffre un texte en AES-256-CBC"""
    if not plain_text:
        return ""
    
    key = get_aes_key()
    iv = os.urandom(16)  # Vecteur d'initialisation aléatoire
    
    # Padding pour que le texte soit multiple de 16 bytes
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plain_text.encode()) + padder.finalize()
    
    # Chiffrement AES-256-CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(padded_data) + encryptor.finalize()
    
    # On stocke iv + encrypted en base64
    result = base64.b64encode(iv + encrypted).decode()
    return result

def decrypt_data(encrypted_text: str) -> str:
    """Déchiffre un texte AES-256-CBC"""
    if not encrypted_text:
        return ""
    
    key = get_aes_key()
    raw = base64.b64decode(encrypted_text)
    
    iv = raw[:16]
    encrypted = raw[16:]
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(encrypted) + decryptor.finalize()
    
    # Enlever le padding
    unpadder = padding.PKCS7(128).unpadder()
    result = unpadder.update(padded) + unpadder.finalize()
    
    return result.decode()

def hash_password(password: str) -> str:
    """Hash le mot de passe avec SHA-256 + encryption AES"""
    import hashlib
    hashed = hashlib.sha256(password.encode()).hexdigest()
    return encrypt_data(hashed)

def verify_password(password: str, encrypted_hash: str) -> bool:
    """Vérifie un mot de passe contre son hash chiffré"""
    import hashlib
    hashed = hashlib.sha256(password.encode()).hexdigest()
    decrypted = decrypt_data(encrypted_hash)
    return hashed == decrypted