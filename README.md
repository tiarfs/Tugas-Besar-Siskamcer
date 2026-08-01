# WebAuthn Passwordless Authentication Web App

Coursework project for **Intelligent Security Systems** (Sistem Keamanan Cerdas), Telkom University. A web application demonstrating passwordless authentication using the **WebAuthn** standard — allowing users to register and log in without a traditional password, using a platform authenticator or security key.

## Overview

Passwords are a common source of security vulnerabilities (weak passwords, reuse, phishing). This project implements the WebAuthn standard end-to-end to explore a more secure, passwordless authentication flow.

## How It Works

**Registration flow:**
1. Client requests a challenge from the server
2. Browser triggers the WebAuthn API (platform authenticator / security key) to generate a key pair
3. The public key and credential ID are sent to the server and stored in the database

**Login flow:**
1. Server issues a new challenge
2. Client signs the challenge using the device's private key
3. Server verifies the signature against the stored public key
4. Access is granted if the signature is valid

## Tech Stack

- **Backend:** Flask (Python)
- **Database:** SQLite
- **Cryptography:** `cryptography`, `cbor2` libraries for attestation and signature verification
- **Frontend:** HTML, Jinja2, JavaScript (WebAuthn browser API)

## Project Structure

```
biometric_auth_app/
├── app.py                 # Main Flask application
├── db.py                  # Database logic
├── webauthn_utils.py      # WebAuthn helper functions
├── biometric_auth.db      # SQLite database
├── static/auth.js         # Client-side WebAuthn handling
└── templates/             # HTML pages (register, login, dashboard)
```

## How to Run

```bash
cd biometric_auth_app
pip install -r requirements.txt
python app.py
```

Then open `http://localhost:5000` in a browser that supports WebAuthn (Chrome, Edge, Firefox).

> **Note:** Testing was done using an available authenticator method (e.g. security key/PIN), as the development device did not have fingerprint/Face ID hardware.

## Author

**Tiar Firman Syah** — Informatics Engineering, Telkom University
