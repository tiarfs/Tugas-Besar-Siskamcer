from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from datetime import timedelta
import json

import db
from webauthn_utils import (
    random_challenge,
    make_registration_options,
    make_login_options,
    parse_registration,
    verify_assertion,
    b64url_encode,
)

app = Flask(__name__)
app.secret_key = "dev-secret"  # ganti nanti untuk production
app.permanent_session_lifetime = timedelta(hours=1)

db.init_db()

def login_user(user_id, username):
    session["user_id"] = user_id
    session["username"] = username

def current_user():
    if "user_id" in session:
        return session["username"]
    return None

@app.route("/")
def home():
    u = current_user()
    return render_template("home.html", user=u)

@app.route("/register")
def reg_page():
    return render_template("register.html")

@app.route("/login")
def login_page():
    return render_template("login.html")

@app.route("/dashboard")
def dash():
    u = current_user()
    if not u:
        return redirect(url_for("login_page"))
    return render_template("dashboard.html", user=u)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

# ------------------------------------------------
# 1. REGISTER OPTIONS
# ------------------------------------------------
@app.route("/register/options", methods=["POST"])
def reg_opt():
    data = request.get_json()
    username = data.get("username", "").strip()

    if not username:
        return jsonify({"error": "username required"}), 400

    # cek user exist / buat baru
    user_row = db.get_user_by_username(username)
    if user_row is None:
        user_id = db.create_user(username)
    else:
        user_id = user_row[0]

    # bikin challenge
    challenge = random_challenge()

    # simpan sementara di session (biar bisa diverifikasi di /register/verify)
    session["challenge_reg"] = challenge
    session["user_id_pending"] = user_id
    session["username_pending"] = username

    # kirim balik opsi WebAuthn ke browser
    opts = make_registration_options(
        username=username,
        user_id=user_id,
        challenge=challenge
    )

    return jsonify(opts)

# ------------------------------------------------
# 2. REGISTER VERIFY
# ------------------------------------------------
@app.route("/register/verify", methods=["POST"])
def reg_verify():
    # ambil challenge yg tadi kita simpan
    challenge = session.get("challenge_reg")
    user_id = session.get("user_id_pending")
    username = session.get("username_pending")
    if not challenge or not user_id or not username:
        return jsonify({"error": "no pending registration"}), 400
    # data credential dari browser (attestation hasil biometrik)
    cred_json = request.get_json()
    try:
        # parse & verifikasi respon register
        credId, pubkey_der, signCount = parse_registration(
            cred_json,
            expected_challenge=challenge
        )
    except Exception as e:
        return jsonify({"error": f"registration verify failed: {e}"}), 400
    # simpan credential ke DB
    db.store_credential(
        user_id,
        credId,
        pubkey_der,
        signCount
    )
    # auto login user
    login_user(user_id, username)
    # bereskan session sementara
    session.pop("challenge_reg", None)
    session.pop("user_id_pending", None)
    session.pop("username_pending", None)
    return jsonify({"status": "ok"})

# ------------------------------------------------
# 3. LOGIN OPTIONS
# ------------------------------------------------
@app.route("/login/options", methods=["POST"])
def login_opt():
    data = request.get_json()
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"error": "username required"}), 400
    user_row = db.get_user_by_username(username)
    if user_row is None:
        return jsonify({"error": "user not found"}), 404
    user_id = user_row[0]
    creds = db.get_credentials_for_user(user_id)
    if not creds:
        return jsonify({"error": "no credentials registered"}), 400
    # siapkan daftar credentialId yg boleh dipakai login
    allowed_credentials = []
    for cred_id, public_key, sign_count in creds:
        allowed_credentials.append({
            "type": "public-key",
            "id": b64url_encode(cred_id)
        })
    challenge = random_challenge()
    # simpan challenge login di session
    session["challenge_login"] = challenge
    session["user_id_pending"] = user_id
    session["username_pending"] = username

    opts = make_login_options(
        allowed_credentials=allowed_credentials,
        challenge=challenge
    )
    return jsonify(opts)

# ------------------------------------------------
# 4. LOGIN VERIFY
# ------------------------------------------------
@app.route("/login/verify", methods=["POST"])
def login_verify():
    challenge = session.get("challenge_login")
    pending_user_id = session.get("user_id_pending")
    pending_username = session.get("username_pending")

    if not challenge or not pending_user_id or not pending_username:
        return jsonify({"error": "no pending login"}), 400
    cred_json = request.get_json()
    # ambil public key yg tersimpan buat user tsb
    creds = db.get_credentials_for_user(pending_user_id)
    if not creds:
        return jsonify({"error": "no stored credentials"}), 400
    # NOTE: untuk demo kita ambil credential pertama saja
    stored_cred_id, stored_pubkey_der, stored_signcount = creds[0]
    try:
        ok = verify_assertion(
            cred_json,
            expected_challenge=challenge,
            pubkey_der=stored_pubkey_der
        )
    except Exception as e:
        return jsonify({"error": f"auth verify failed: {e}"}), 400
    if not ok:
        return jsonify({"error": "invalid signature"}), 400
    # sukses -> bikin session login final
    login_user(pending_user_id, pending_username)
    # bersihin session pending login
    session.pop("challenge_login", None)
    session.pop("user_id_pending", None)
    session.pop("username_pending", None)
    return jsonify({"status": "ok"})
if __name__ == "__main__":
    app.run(debug=True)
