// Passkeys (WebAuthn) : connexion et enregistrement. Le serveur fournit le défi
// (/connexion/options, /passkeys/options), le navigateur le fait signer, puis renvoie la
// réponse (/connexion/verifier, /passkeys/verifier). Les formulaires sont repérés par
// data-passkey-login et data-passkey-register ; rien n'est écrit en ligne (CSP stricte).
(function () {
  "use strict";
  var doc = document;

  function b64urlToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64url(buf) {
    if (!buf) return null;
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function descriptors(list) {
    return (list || []).map(function (c) { return { type: c.type, id: b64urlToBuf(c.id), transports: c.transports }; });
  }

  function post(url, body) {
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "HX-Request": "true", Accept: "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || ("Erreur " + r.status));
        return j;
      });
    });
  }

  function say(form, msg) {
    var el = form.querySelector("#passkey-error") || doc.getElementById("passkey-error");
    if (!el) { window.alert(msg); return; }
    el.textContent = msg;
    el.hidden = !msg;
  }

  // Les erreurs du navigateur, dites en français.
  function why(e) {
    if (!e) return "Échec.";
    switch (e.name) {
      case "NotAllowedError": return "Opération annulée ou délai dépassé.";
      case "InvalidStateError": return "Cette passkey est déjà enregistrée sur cet appareil.";
      case "SecurityError": return "Le navigateur refuse les passkeys à cette adresse : il faut HTTPS et le domaine du dashboard (ou http://localhost).";
      case "NotSupportedError": return "Ce navigateur ou cet appareil ne gère pas les passkeys.";
    }
    return e.message || String(e);
  }

  function supported(form) {
    if (window.PublicKeyCredential && navigator.credentials) return true;
    say(form, window.isSecureContext ? "Ce navigateur ne gère pas les passkeys." :
      "Les passkeys demandent une connexion sécurisée : ouvrez le dashboard en HTTPS (ou par http://localhost).");
    return false;
  }

  function busy(form, on) {
    var b = form.querySelector("button[type=submit], button:not([type])");
    if (b) { b.disabled = on; b.classList.toggle("htmx-request", on); }
  }

  // Où revenir après la connexion : un chemin de ce dashboard seulement (le serveur l'a déjà
  // vérifié ; « // » et « /\ » désigneraient une autre machine).
  function next(form) {
    var n = form.getAttribute("data-next") || "/";
    return n.charAt(0) === "/" && n.charAt(1) !== "/" && n.charAt(1) !== "\\" ? n : "/";
  }

  function login(form) {
    var id;
    return post("/connexion/options").then(function (o) {
      id = o.id;
      var pk = o.publicKey;
      pk.challenge = b64urlToBuf(pk.challenge);
      pk.allowCredentials = descriptors(pk.allowCredentials);
      return navigator.credentials.get({ publicKey: pk });
    }).then(function (cred) {
      var r = cred.response;
      return post("/connexion/verifier", {
        id: id,
        credential: {
          id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
          response: {
            clientDataJSON: bufToB64url(r.clientDataJSON), authenticatorData: bufToB64url(r.authenticatorData),
            signature: bufToB64url(r.signature), userHandle: bufToB64url(r.userHandle)
          }
        }
      });
    }).then(function () { window.location.assign(next(form)); });
  }

  function register(form) {
    var code = form.elements.code ? form.elements.code.value : "";
    var name = form.elements.name ? form.elements.name.value : "";
    var id;
    return post("/passkeys/options", { code: code }).then(function (o) {
      id = o.id;
      var pk = o.publicKey;
      pk.challenge = b64urlToBuf(pk.challenge);
      pk.user.id = b64urlToBuf(pk.user.id);
      pk.excludeCredentials = descriptors(pk.excludeCredentials);
      return navigator.credentials.create({ publicKey: pk });
    }).then(function (cred) {
      var r = cred.response;
      return post("/passkeys/verifier", {
        id: id, name: name,
        credential: {
          id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
          response: {
            clientDataJSON: bufToB64url(r.clientDataJSON), attestationObject: bufToB64url(r.attestationObject),
            transports: r.getTransports ? r.getTransports() : []
          }
        }
      });
    }).then(function () { window.location.assign(next(form)); });
  }

  doc.addEventListener("submit", function (e) {
    var form = e.target;
    var isLogin = form.hasAttribute("data-passkey-login");
    if (!isLogin && !form.hasAttribute("data-passkey-register")) return;
    e.preventDefault();
    say(form, "");
    if (!supported(form)) return;
    busy(form, true);
    (isLogin ? login(form) : register(form)).catch(function (err) {
      say(form, why(err));
    }).then(function () { busy(form, false); });
  });
})();
