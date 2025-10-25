import React, { useState } from "react";

// --- Helper Functions ---
const toBase64Url = (str) =>
  btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const encodeJsonToBase64Url = (obj) =>
  toBase64Url(unescape(encodeURIComponent(JSON.stringify(obj))));

const bufferToBase64Url = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return toBase64Url(binary);
};

export default function CertificateManager() {
  const [tab, setTab] = useState("download");
  const [accountUrl, setAccountUrl] = useState("");
  const [nonce, setNonce] = useState("");
  const [privateKeyPem, setPrivateKeyPem] = useState("");
  const [cryptoKey, setCryptoKey] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [certificatePem, setCertificatePem] = useState("");
  const [certUrl, setCertUrl] = useState("");
  const [renewUrl, setRenewUrl] = useState("");
  const [revokeUrl] = useState("https://acme-staging-v02.api.letsencrypt.org/acme/revoke-cert");

  // --- Import Account Private Key ---
  const importPrivateKey = async () => {
    try {
      if (!privateKeyPem.trim()) {
        setError("⚠️ Please paste your ACME Account Private Key PEM first.");
        return;
      }
      const pemContents = privateKeyPem
        .replace("-----BEGIN PRIVATE KEY-----", "")
        .replace("-----END PRIVATE KEY-----", "")
        .replace(/\s+/g, "");
      const binaryDer = Uint8Array.from(atob(pemContents), (c) => c.charCodeAt(0));
      const key = await window.crypto.subtle.importKey(
        "pkcs8",
        binaryDer.buffer,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        true,
        ["sign"]
      );
      setCryptoKey(key);
      setError("");
      alert("✅ Account key imported successfully.");
    } catch (err) {
      setError("❌ Failed to import key: " + err.message);
    }
  };

  const getNewNonce = async () => {
    try {
      const res = await fetch("https://acme-staging-v02.api.letsencrypt.org/acme/new-nonce", {
        method: "HEAD",
      });
      const replayNonce = res.headers.get("Replay-Nonce");
      setNonce(replayNonce);
      alert("✅ New nonce fetched!");
    } catch (err) {
      setError("❌ Failed to fetch nonce: " + err.message);
    }
  };

  // --- Common JWS Signer ---
  const signRequest = async (url, payloadObj = {}) => {
    if (!cryptoKey) throw new Error("Import your ACME account key first.");
    if (!accountUrl.trim()) throw new Error("Account URL is missing.");
    if (!nonce.trim()) throw new Error("Nonce is missing.");

    const protectedHeader = {
      alg: "RS256",
      kid: accountUrl,
      nonce,
      url,
    };

    const protectedB64 = encodeJsonToBase64Url(protectedHeader);
    const payloadB64 =
      payloadObj && Object.keys(payloadObj).length > 0
        ? encodeJsonToBase64Url(payloadObj)
        : "";

    const signingInput = new TextEncoder().encode(`${protectedB64}.${payloadB64}`);
    const signatureBuffer = await window.crypto.subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      cryptoKey,
      signingInput
    );
    const signatureB64 = bufferToBase64Url(signatureBuffer);

    return {
      protected: protectedB64,
      payload: payloadB64,
      signature: signatureB64,
    };
  };

  // --- Download Certificate ---
  const downloadCertificate = async () => {
    try {
      setLoading(true);
      setError("");

      const body = await signRequest(certUrl);
      const res = await fetch(certUrl, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      const replayNonce = res.headers.get("Replay-Nonce");
      if (replayNonce) setNonce(replayNonce);
      if (!res.ok) throw new Error(`ACME GET failed: ${res.status}`);

      const certPem = await res.text();
      setCertificatePem(certPem);
    } catch (err) {
      setError("❌ Certificate download failed: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  // --- Renew Certificate (simulated) ---
  const renewCertificate = async () => {
    try {
      setLoading(true);
      setError("");

      const body = await signRequest(renewUrl);
      const res = await fetch(renewUrl, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) throw new Error(`ACME Renewal failed: ${res.status}`);
      const certPem = await res.text();
      setCertificatePem(certPem);
      alert("✅ Certificate renewed successfully!");
    } catch (err) {
      setError("❌ Renewal failed: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  // --- Revoke Certificate ---
  const revokeCertificate = async () => {
    try {
      if (!certificatePem) throw new Error("Certificate PEM is required for revocation.");
      setLoading(true);
      setError("");

      const der = atob(
        certificatePem
          .replace("-----BEGIN CERTIFICATE-----", "")
          .replace("-----END CERTIFICATE-----", "")
          .replace(/\s+/g, "")
      );
      const derArray = new Uint8Array([...der].map((ch) => ch.charCodeAt(0)));

      const payload = {
        certificate: toBase64Url(derArray.reduce((acc, byte) => acc + String.fromCharCode(byte), "")),
      };

      const body = await signRequest(revokeUrl, payload);
      const res = await fetch(revokeUrl, {
        method: "POST",
        headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) throw new Error(`Revocation failed: ${res.status}`);
      alert("🚫 Certificate revoked successfully!");
    } catch (err) {
      setError("❌ Revocation failed: " + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ padding: 20, fontFamily: "Arial" }}>
      <h2>🔐 ACME Certificate Manager</h2>
      <div>
        <button onClick={() => setTab("download")}>Download</button>
        <button onClick={() => setTab("renew")}>Renew</button>
        <button onClick={() => setTab("revoke")}>Revoke</button>
      </div>

      <div style={{ marginTop: 20 }}>
        <textarea
          rows={5}
          cols={60}
          placeholder="Paste ACME Account Private Key PEM"
          value={privateKeyPem}
          onChange={(e) => setPrivateKeyPem(e.target.value)}
        />
        <br />
        <button onClick={importPrivateKey}>Import Account Key</button>
      </div>

      <div style={{ marginTop: 10 }}>
        <label>Account URL *</label>
        <input
          style={{ width: 500 }}
          value={accountUrl}
          onChange={(e) => setAccountUrl(e.target.value)}
        />
      </div>

      <div style={{ marginTop: 10 }}>
        <label>Replay Nonce *</label>
        <input
          style={{ width: 500 }}
          value={nonce}
          onChange={(e) => setNonce(e.target.value)}
        />
        <button style={{ marginLeft: 10 }} onClick={getNewNonce}>
          Get New Nonce
        </button>
      </div>

      {/* Download Tab */}
      {tab === "download" && (
        <div style={{ marginTop: 20 }}>
          <h3>📥 Download Certificate</h3>
          <input
            style={{ width: 500 }}
            placeholder="Certificate URL"
            value={certUrl}
            onChange={(e) => setCertUrl(e.target.value)}
          />
          <button onClick={downloadCertificate} disabled={loading}>
            {loading ? "Downloading..." : "Download Certificate"}
          </button>
        </div>
      )}

      {/* Renew Tab */}
      {tab === "renew" && (
        <div style={{ marginTop: 20 }}>
          <h3>🔁 Renew Certificate</h3>
          <input
            style={{ width: 500 }}
            placeholder="Order or Certificate URL for Renewal"
            value={renewUrl}
            onChange={(e) => setRenewUrl(e.target.value)}
          />
          <button onClick={renewCertificate} disabled={loading}>
            {loading ? "Renewing..." : "Renew Certificate"}
          </button>
        </div>
      )}

      {/* Revoke Tab */}
      {tab === "revoke" && (
        <div style={{ marginTop: 20 }}>
          <h3>🚫 Revoke Certificate</h3>
          <textarea
            rows={10}
            cols={60}
            placeholder="Paste the Certificate PEM to Revoke"
            value={certificatePem}
            onChange={(e) => setCertificatePem(e.target.value)}
          />
          <br />
          <button onClick={revokeCertificate} disabled={loading}>
            {loading ? "Revoking..." : "Revoke Certificate"}
          </button>
        </div>
      )}

      {error && <p style={{ color: "red", marginTop: 10 }}>{error}</p>}
    </div>
  );
}
