/*
 * NVP admin WebAuthn helper.
 *
 * It only talks to same-origin endpoints and never handles a secret beyond the
 * credential options/response produced by navigator.credentials. The CSRF token
 * is read from the double-submit cookie named in <body data-csrf-name>.
 */
(function () {
  'use strict';

  function csrfCookieName() {
    return (document.body && document.body.dataset && document.body.dataset.csrfName) || 'nvp_csrf';
  }

  function csrfToken() {
    var name = csrfCookieName();
    var parts = document.cookie ? document.cookie.split('; ') : [];
    for (var i = 0; i < parts.length; i++) {
      var idx = parts[i].indexOf('=');
      if (idx < 0) continue;
      if (parts[i].slice(0, idx) === name) {
        return decodeURIComponent(parts[i].slice(idx + 1));
      }
    }
    return '';
  }

  function b64urlToBuf(value) {
    if (!value) return new Uint8Array(0);
    var s = String(value).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bufToB64url(buf) {
    if (!buf) return '';
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function showError(message) {
    var el = document.querySelector('[data-passkey-error]');
    if (el) {
      el.textContent = message;
      el.hidden = false;
    } else {
      window.alert(message);
    }
  }

  function clearError() {
    var el = document.querySelector('[data-passkey-error]');
    if (el) {
      el.textContent = '';
      el.hidden = true;
    }
  }

  function postJSON(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken(),
        'Accept': 'application/json'
      },
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error(data.error || ('请求失败（HTTP ' + res.status + '）'));
        return data;
      });
    });
  }

  function prepareCreationOptions(options) {
    var pk = options.publicKey || options;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.user && pk.user.id) {
      pk.user = Object.assign({}, pk.user, { id: b64urlToBuf(pk.user.id) });
    }
    if (pk.excludeCredentials) {
      pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
        return { type: c.type, id: b64urlToBuf(c.id), transports: c.transports || [] };
      });
    }
    return pk;
  }

  function prepareRequestOptions(options) {
    var pk = options.publicKey || options;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.allowCredentials) {
      pk.allowCredentials = pk.allowCredentials.map(function (c) {
        return { type: c.type, id: b64urlToBuf(c.id), transports: c.transports || [] };
      });
    }
    pk.userVerification = 'required';
    return pk;
  }

  function serializeAssertion(cred) {
    var r = cred.response;
    var out = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(r.clientDataJSON),
        authenticatorData: bufToB64url(r.authenticatorData),
        signature: bufToB64url(r.signature)
      }
    };
    if (r.userHandle) out.response.userHandle = bufToB64url(r.userHandle);
    return out;
  }

  function serializeAttestation(cred) {
    var r = cred.response;
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(r.clientDataJSON),
        attestationObject: bufToB64url(r.attestationObject),
        transports: (typeof r.getTransports === 'function') ? r.getTransports() : []
      }
    };
  }

  function requireWebAuthn() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('此浏览器不支持 WebAuthn，或当前页面不是安全上下文（HTTPS / localhost）。');
    }
  }

  function passkeyLogin() {
    clearError();
    try {
      requireWebAuthn();
      postJSON('/auth/passkey/begin', {}).then(function (options) {
        return navigator.credentials.get({ publicKey: prepareRequestOptions(options) });
      }).then(function (cred) {
        return postJSON('/auth/passkey/finish', serializeAssertion(cred));
      }).then(function (data) {
        window.location.assign(data.redirect || '/dashboard');
      }).catch(function (err) {
        showError(err && err.message ? err.message : String(err));
      });
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  }

  function passkeyRegister() {
    clearError();
    try {
      requireWebAuthn();
      postJSON('/passkeys/begin', {}).then(function (options) {
        return navigator.credentials.create({ publicKey: prepareCreationOptions(options) });
      }).then(function (cred) {
        return postJSON('/passkeys/finish', serializeAttestation(cred));
      }).then(function (data) {
        window.location.assign(data.redirect || '/passkeys');
      }).catch(function (err) {
        showError(err && err.message ? err.message : String(err));
      });
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  }

  function bootstrapPasskey(token) {
    clearError();
    try {
      requireWebAuthn();
      var q = '?token=' + encodeURIComponent(token);
      postJSON('/bootstrap/passkey/begin' + q, { token: token }).then(function (options) {
        return navigator.credentials.create({ publicKey: prepareCreationOptions(options) });
      }).then(function (cred) {
        return postJSON('/bootstrap/passkey/finish' + q, serializeAttestation(cred));
      }).then(function (data) {
        window.location.assign(data.redirect || ('/bootstrap' + q));
      }).catch(function (err) {
        showError(err && err.message ? err.message : String(err));
      });
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  }

  function wire() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-login]'), function (btn) {
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        passkeyLogin();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-register]'), function (btn) {
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        passkeyRegister();
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-bootstrap-passkey]'), function (btn) {
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        bootstrapPasskey(btn.dataset.token || '');
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('form[data-confirm]'), function (form) {
      form.addEventListener('submit', function (e) {
        if (!window.confirm(form.dataset.confirm)) e.preventDefault();
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire);
  } else {
    wire();
  }
})();
