import sqlite3
import os

DB_PATH = "biometric_auth.db"

def init_db():
    first_time = not os.path.exists(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    if first_time:
        cur = conn.cursor()
        # tabel user
        cur.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL
        );
        """)
        # tabel credential webauthn
        cur.execute("""
        CREATE TABLE credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            cred_id BLOB NOT NULL,
            public_key BLOB NOT NULL,
            sign_count INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """)
        conn.commit()
    return conn

def get_conn():
    return sqlite3.connect(DB_PATH)

def get_user_by_username(username):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, username FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    return row  # (id, username) or None

def create_user(username):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("INSERT INTO users (username) VALUES (?)", (username,))
    conn.commit()
    uid = cur.lastrowid
    conn.close()
    return uid

def store_credential(user_id, cred_id, public_key, sign_count):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO credentials (user_id, cred_id, public_key, sign_count)
        VALUES (?, ?, ?, ?)
    """, (user_id, cred_id, public_key, sign_count))
    conn.commit()
    conn.close()

def get_credentials_for_user(user_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT cred_id, public_key, sign_count
        FROM credentials
        WHERE user_id = ?
    """, (user_id,))
    rows = cur.fetchall()
    conn.close()
    return rows

def get_credential_by_id(cred_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT c.cred_id, c.public_key, c.sign_count, u.id, u.username
        FROM credentials c
        JOIN users u ON u.id = c.user_id
        WHERE c.cred_id = ?
    """, (cred_id,))
    row = cur.fetchone()
    conn.close()
    return row
