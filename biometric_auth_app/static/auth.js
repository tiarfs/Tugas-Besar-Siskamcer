async function startRegister() {
  console.log("[REGISTER] start");
  try {
    const usernameEl = document.getElementById("regUsername");
    if (!usernameEl) {
      alert("regUsername input not found in DOM");
      return;
    }
    const username = usernameEl.value.trim();
    console.log("[REGISTER] username =", username);

    // 1. minta opsi dari server
    const resp = await fetch("/register/options", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({username})
    });
    console.log("[REGISTER] /register/options status", resp.status);

    const opts = await resp.json();
    console.log("[REGISTER] options response", opts);

    if (opts.error) {
      alert("Server error: " + opts.error);
      return;
    }

    // 2. siapkan publicKey untuk WebAuthn
    const publicKey = preformatCreate(opts.publicKey);
    console.log("[REGISTER] calling navigator.credentials.create with:", publicKey);

    // 3. panggil WebAuthn (akan trigger fingerprint / Windows Hello)
    const cred = await navigator.credentials.create({publicKey});
    console.log("[REGISTER] got credential from authenticator:", cred);

    // 4. kirim credential balik ke server untuk disimpan
    const verifyResp = await fetch("/register/verify", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(credToJSON(cred))
    });
    console.log("[REGISTER] /register/verify status", verifyResp.status);

    const verifyJson = await verifyResp.json();
    console.log("[REGISTER] verify response", verifyJson);

    if (verifyJson.status === "ok") {
      // langsung redirect ke dashboard
      window.location.href = "/dashboard";
    } else {
      alert("Registration failed: " + (verifyJson.error || "unknown"));
    }
  } catch (err) {
    console.error("[REGISTER] exception:", err);
    alert("Register error: " + err);
  }
}

async function startLogin() {
  console.log("[LOGIN] start");
  try {
    const usernameEl = document.getElementById("loginUsername");
    if (!usernameEl) {
      alert("loginUsername input not found in DOM");
      return;
    }
    const username = usernameEl.value.trim();
    console.log("[LOGIN] username =", username);

    // 1. minta challenge dari server
    const resp = await fetch("/login/options", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({username})
    });
    console.log("[LOGIN] /login/options status", resp.status);

    const opts = await resp.json();
    console.log("[LOGIN] options response", opts);

    if (opts.error) {
      alert("Server error: " + opts.error);
      return;
    }

    // 2. siapkan request assertion
    const publicKey = preformatGet(opts.publicKey);
    console.log("[LOGIN] calling navigator.credentials.get with:", publicKey);

    // 3. minta authenticator verifikasi user (fingerprint dsb)
    const assertion = await navigator.credentials.get({publicKey});
    console.log("[LOGIN] got assertion:", assertion);

    // 4. kirim hasil verifikasi ke server
    const verifyResp = await fetch("/login/verify", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(credToJSON(assertion))
    });
    console.log("[LOGIN] /login/verify status", verifyResp.status);

    const verifyJson = await verifyResp.json();
    console.log("[LOGIN] verify response", verifyJson);

    if (verifyJson.status === "ok") {
      // sukses login → redirect ke dashboard
      window.location.href = "/dashboard";
    } else {
      alert("Login failed: " + (verifyJson.error || "unknown"));
    }
  } catch (err) {
    console.error("[LOGIN] exception:", err);
    alert("Login error: " + err);
  }
}


// --- helper functions below ---

function b64ToBuf(b64) {
  const pad = "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob((b64 + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

function preformatCreate(o){
  // o: publicKeyCredentialCreationOptions dari server
  o.challenge = b64ToBuf(o.challenge);
  // WebAuthn butuh ArrayBuffer untuk user.id
  o.user.id = new TextEncoder().encode(o.user.id);

  if (o.excludeCredentials) {
    o.excludeCredentials = o.excludeCredentials.map(c => ({
      type: c.type,
      id: b64ToBuf(c.id)
    }));
  }
  return o;
}

function preformatGet(o){
  // o: publicKeyCredentialRequestOptions dari server
  o.challenge = b64ToBuf(o.challenge);

  if (o.allowCredentials) {
    o.allowCredentials = o.allowCredentials.map(c => ({
      type: c.type,
      id: b64ToBuf(c.id)
    }));
  }
  return o;
}

function bufToB64(b){
  return btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g,"-")
    .replace(/\//g,"_")
    .replace(/=+$/,"");
}

function credToJSON(cred){
  const o = {
    id: cred.id,
    type: cred.type,
    rawId: bufToB64(cred.rawId),
    response: {}
  };

  const resp = cred.response;
  if (resp.attestationObject) {
    o.response.attestationObject = bufToB64(resp.attestationObject);
  }
  if (resp.clientDataJSON) {
    o.response.clientDataJSON = bufToB64(resp.clientDataJSON);
  }
  if (resp.authenticatorData) {
    o.response.authenticatorData = bufToB64(resp.authenticatorData);
  }
  if (resp.signature) {
    o.response.signature = bufToB64(resp.signature);
  }
  if (resp.userHandle) {
    o.response.userHandle = bufToB64(resp.userHandle);
  }

  return o;
}
