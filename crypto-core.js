/*
 * RVTMate Offline Mobile License Signer — Pure WebCrypto Core
 * 100% Zero-Dependency Browser/Node WebCrypto implementation matching
 * GOAT.LicenseGenerator (LicenseSignerService, ActivationRequestV4Parser,
 * LicenseIssuerCodec) byte-for-byte.
 */

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.RVTMateCrypto = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const PRIVATE_KEY_HEADER = "GOAT-PRIVATE-KEY-V1";
  const SIGNED_LICENSE_HEADER = "GOAT-SIGNED-LICENSE-V1";
  const PAYLOAD_HEADER_V3 = "GOAT-LICENSE-PAYLOAD-V3";
  const PAYLOAD_HEADER_V4 = "GOAT-LICENSE-PAYLOAD-V4";
  const SCHEMA_VERSION_V3 = "3";
  const SCHEMA_VERSION_V4 = "4";
  const SECURITY_MODE_TPM = "TPM";
  const SECURITY_MODE_SOFTWARE_KSP = "SOFTWARE_KSP";

  const REQUEST_HEADER_V4 = "GOAT-ACTIVATION-REQUEST-V4";
  const REQUEST_HEADER_V5 = "GOAT-ACTIVATION-REQUEST-V5";
  const REQUEST_HEADER_V6 = "GOAT-ACTIVATION-REQUEST-V6";
  const REQUIRED_TPM_PROVIDER = "Microsoft Platform Crypto Provider";
  const ENTERPRISE_SOFTWARE_KSP_PROVIDER = "Microsoft Software Key Storage Provider";
  const REQUIRED_TPM_KEY_BITS = 2048;
  const REQUIRED_RSA2048_BYTES = 256;
  const REQUIRED_RSA4096_BYTES = 512;

  const MAXIMUM_REQUEST_BYTES = 65536;
  const MAXIMUM_PRIVATE_KEY_BYTES = 65536;

  const SUPPORTED_REVIT_VERSIONS = ["2021", "2022", "2023", "2024", "2025", "2026", "2027"];

  const TRUSTED_PRODUCTION_KEY_FINGERPRINTS = Object.freeze({
    "GOAT-KEY-PROD-01": "6F666690840314906273EEB948519891319903140E14690335B83332D8E1B640",
  });

  // .NET DateTime.Ticks using BigInt (exact 64-bit precision, zero JS float loss)
  const DOTNET_EPOCH_TICKS = 621355968000000000n;
  const DOTNET_MAX_TICKS = 3155378975999999999n;
  const TICKS_PER_MS = 10000n;
  const TICKS_PER_SECOND = 10000000n;
  const FIXED_TRIAL_TICKS = 30n * 86400n * TICKS_PER_SECOND;

  const OID_PBES2 = "1.2.840.113549.1.5.13";
  const OID_PBKDF2 = "1.2.840.113549.1.5.12";
  const OID_HMAC_SHA1 = "1.2.840.113549.2.7";
  const OID_HMAC_SHA256 = "1.2.840.113549.2.9";
  const OID_HMAC_SHA384 = "1.2.840.113549.2.10";
  const OID_HMAC_SHA512 = "1.2.840.113549.2.11";
  const OID_AES256_CBC = "2.16.840.1.101.3.4.1.42";
  const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";

  const SHA256_RE = /^[0-9A-F]{64}$/;
  const REQ_ID_RE = /^[0-9A-F]{32}$/;
  const MACHINE_ID_RE = /^GOAT(?:-[0-9A-F]{4}){6}$/;
  const KEY_ID_RE = /^[A-Z0-9-]+$/;

  const utf8Enc = new TextEncoder();

  function getSubtle() {
    const c = globalThis.crypto;
    if (!c || !c.subtle) {
      throw new Error(
        "WebCrypto (crypto.subtle) is unavailable. Open this app via HTTPS (or Add to Home Screen) so Apple WebCrypto is active."
      );
    }
    return c.subtle;
  }

  function bytesToBase64(bytes) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    if (typeof b64 !== "string" || b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
      throw new Error("Invalid Base64 data.");
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function bytesToHexUpper(bytes) {
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex.toUpperCase();
  }

  function utf8ToBase64(str) {
    return bytesToBase64(utf8Enc.encode(str));
  }

  function stripLeadingZeroByte(bytes) {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) {
      start++;
    }
    return bytes.subarray(start);
  }

  function bitLengthOfUnsignedBE(bytes) {
    const trimmed = stripLeadingZeroByte(bytes);
    if (trimmed.length === 0 || (trimmed.length === 1 && trimmed[0] === 0)) {
      return 0;
    }
    const top = trimmed[0];
    let topBits = 0;
    for (let b = top; b > 0; b >>= 1) topBits++;
    return (trimmed.length - 1) * 8 + topBits;
  }

  function randomUuidHexUpper() {
    const buf = new Uint8Array(16);
    globalThis.crypto.getRandomValues(buf);
    buf[6] = (buf[6] & 0x0f) | 0x40;
    buf[8] = (buf[8] & 0x3f) | 0x80;
    return bytesToHexUpper(buf);
  }

  // =========================================================================
  // .NET TICKS HELPERS (EXACT BIGINT)
  // =========================================================================

  function utcNowDotNetTicks() {
    return DOTNET_EPOCH_TICKS + BigInt(Date.now()) * TICKS_PER_MS;
  }

  function dotNetTicksToDate(ticksBig) {
    const ticks = typeof ticksBig === "bigint" ? ticksBig : BigInt(ticksBig);
    if (ticks <= 0n || ticks > DOTNET_MAX_TICKS) {
      throw new Error("UTC ticks value is out of range.");
    }
    const ms = Number((ticks - DOTNET_EPOCH_TICKS) / TICKS_PER_MS);
    return new Date(ms);
  }

  function formatUtcTicks(ticksBig) {
    const d = dotNetTicksToDate(ticksBig);
    return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
  }

  function dateStringEndOfDayDotNetTicks(yyyyMmDd) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec((yyyyMmDd || "").trim());
    if (!m) {
      throw new Error("Expiry date must be in YYYY-MM-DD format.");
    }
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    const nextDayMs = Date.UTC(year, month - 1, day + 1, 0, 0, 0, 0);
    // Validate calendar date didn't overflow
    const check = new Date(Date.UTC(year, month - 1, day));
    if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) {
      throw new Error("Expiry calendar date is invalid.");
    }
    return DOTNET_EPOCH_TICKS + BigInt(nextDayMs) * TICKS_PER_MS - 1n;
  }

  // =========================================================================
  // MINIMAL STRICT ASN.1 DER PARSER
  // =========================================================================

  function derReadTlv(data, offset) {
    if (offset >= data.length) throw new Error("Unexpected end of DER data.");
    const tag = data[offset++];
    if (offset >= data.length) throw new Error("Unexpected end of DER length.");
    const firstLen = data[offset++];
    let length;
    if (firstLen < 0x80) {
      length = firstLen;
    } else if (firstLen === 0x80) {
      throw new Error("Indefinite DER length is not allowed.");
    } else {
      const numOctets = firstLen & 0x7f;
      if (numOctets > 4 || offset + numOctets > data.length) {
        throw new Error("DER length exceeds buffer.");
      }
      length = 0;
      for (let i = 0; i < numOctets; i++) {
        length = (length << 8) | data[offset++];
      }
    }
    if (offset + length > data.length) {
      throw new Error("DER value exceeds buffer.");
    }
    const value = data.subarray(offset, offset + length);
    return { tag, value, nextOffset: offset + length };
  }

  function derParseChildren(content) {
    const items = [];
    let pos = 0;
    while (pos < content.length) {
      const node = derReadTlv(content, pos);
      items.push(node);
      pos = node.nextOffset;
    }
    return items;
  }

  function derParseSequence(data) {
    const node = derReadTlv(data, 0);
    if (node.tag !== 0x30 || node.nextOffset !== data.length) {
      throw new Error("Expected complete DER SEQUENCE.");
    }
    return derParseChildren(node.value);
  }

  function derDecodeOid(raw) {
    if (!raw.length) throw new Error("Empty DER OID.");
    const parts = [Math.floor(raw[0] / 40), raw[0] % 40];
    let val = 0;
    for (let i = 1; i < raw.length; i++) {
      const b = raw[i];
      val = val * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) {
        parts.push(val);
        val = 0;
      }
    }
    if ((raw[raw.length - 1] & 0x80) !== 0) {
      throw new Error("Truncated DER OID.");
    }
    return parts.join(".");
  }

  function derDecodeSmallInt(raw) {
    if (!raw.length || raw.length > 6 || (raw[0] & 0x80) !== 0) {
      throw new Error("Invalid positive DER INTEGER.");
    }
    let v = 0;
    for (let i = 0; i < raw.length; i++) {
      v = v * 256 + raw[i];
    }
    return v;
  }

  // =========================================================================
  // PUBLIC KEY FINGERPRINT (EXACT MATCH TO C#)
  // =========================================================================

  async function computePublicKeyFingerprint(modulusBytes, exponentBytes) {
    const canonical = new Uint8Array(4 + modulusBytes.length + 4 + exponentBytes.length);
    const view = new DataView(canonical.buffer);
    let pos = 0;
    view.setUint32(pos, modulusBytes.length, false);
    pos += 4;
    canonical.set(modulusBytes, pos);
    pos += modulusBytes.length;
    view.setUint32(pos, exponentBytes.length, false);
    pos += 4;
    canonical.set(exponentBytes, pos);

    const hashBuf = await getSubtle().digest("SHA-256", canonical);
    canonical.fill(0);
    return bytesToHexUpper(new Uint8Array(hashBuf));
  }

  // =========================================================================
  // PRIVATE KEY PARSER & WEBCRYPTO UNLOCK
  // =========================================================================

  function readField(line, expectedName) {
    const prefix = expectedName + "=";
    if (!line.startsWith(prefix)) {
      throw new Error(`Expected field '${expectedName}' at this position.`);
    }
    return line.slice(prefix.length);
  }

  function normalizeKeyId(value) {
    const norm = (value || "").trim().toUpperCase();
    if (!norm || !KEY_ID_RE.test(norm)) {
      throw new Error("Signing Key ID is invalid.");
    }
    return norm;
  }

  function parsePrivateKeyFileText(text) {
    if (!text || text.length > MAXIMUM_PRIVATE_KEY_BYTES) {
      throw new Error("Private key file is empty or unexpectedly large.");
    }
    const clean = text.startsWith("\ufeff") ? text.slice(1) : text;
    const normalized = clean.replace(/\r\n/g, "\n");
    if (normalized.includes("\r")) {
      throw new Error("Private key file line endings are invalid.");
    }
    const lines = normalized.split("\n");
    if (lines.length === 7 && lines[6] === "") {
      lines.pop();
    }
    if (lines.length !== 6 || lines[0] !== PRIVATE_KEY_HEADER) {
      throw new Error("The selected file is not a supported GOAT-PRIVATE-KEY-V1 file.");
    }
    const keyId = normalizeKeyId(readField(lines[1], "KEY_ID"));
    if (
      readField(lines[2], "ALGORITHM") !== "RSA-4096-SHA256" ||
      readField(lines[3], "FORMAT") !== "ENCRYPTED-PKCS8" ||
      readField(lines[4], "PROTECTION") !== "PBKDF2-SHA256-AES256-CBC"
    ) {
      throw new Error("The private key metadata is not supported.");
    }
    const encryptedPkcs8 = base64ToBytes(readField(lines[5], "DATA"));
    return { keyId, encryptedPkcs8 };
  }

  async function unlockPrivateKey(keyText, password, trustedFingerprints) {
    if (!password) {
      throw new Error("Enter the private key password.");
    }
    const pkg = parsePrivateKeyFileText(keyText);
    const subtle = getSubtle();

    // Parse EncryptedPrivateKeyInfo (PBES2 -> PBKDF2 + AES-256-CBC)
    const top = derParseSequence(pkg.encryptedPkcs8);
    if (top.length !== 2 || top[0].tag !== 0x30 || top[1].tag !== 0x04) {
      throw new Error("Encrypted PKCS#8 structure is invalid.");
    }
    const algSeq = derParseChildren(top[0].value);
    if (algSeq.length !== 2 || algSeq[0].tag !== 0x06 || algSeq[1].tag !== 0x30) {
      throw new Error("Encrypted PKCS#8 algorithm header is invalid.");
    }
    if (derDecodeOid(algSeq[0].value) !== OID_PBES2) {
      throw new Error("Unsupported PKCS#8 encryption (expected PBES2).");
    }
    const pbes2 = derParseChildren(algSeq[1].value);
    if (pbes2.length !== 2 || pbes2[0].tag !== 0x30 || pbes2[1].tag !== 0x30) {
      throw new Error("PBES2 parameters are invalid.");
    }

    // PBKDF2 parameters
    const kdfSeq = derParseChildren(pbes2[0].value);
    if (kdfSeq.length !== 2 || kdfSeq[0].tag !== 0x06 || derDecodeOid(kdfSeq[0].value) !== OID_PBKDF2) {
      throw new Error("Unsupported PBES2 KDF (expected PBKDF2).");
    }
    const pbkdf2Items = derParseChildren(kdfSeq[1].value);
    if (pbkdf2Items.length < 2 || pbkdf2Items[0].tag !== 0x04 || pbkdf2Items[1].tag !== 0x02) {
      throw new Error("PBKDF2 salt/iterationCount are invalid.");
    }
    const salt = pbkdf2Items[0].value;
    const iterations = derDecodeSmallInt(pbkdf2Items[1].value);
    if (iterations < 1000 || iterations > 5000000) {
      throw new Error("Unexpected PBKDF2 iteration count.");
    }
    let dkLen = 32;
    let hashName = "SHA-1";
    for (let i = 2; i < pbkdf2Items.length; i++) {
      const item = pbkdf2Items[i];
      if (item.tag === 0x02) {
        dkLen = derDecodeSmallInt(item.value);
      } else if (item.tag === 0x30) {
        const prfItems = derParseChildren(item.value);
        const oid = derDecodeOid(prfItems[0].value);
        const map = {
          [OID_HMAC_SHA1]: "SHA-1",
          [OID_HMAC_SHA256]: "SHA-256",
          [OID_HMAC_SHA384]: "SHA-384",
          [OID_HMAC_SHA512]: "SHA-512",
        };
        if (!map[oid]) throw new Error("Unsupported PBKDF2 PRF OID.");
        hashName = map[oid];
      }
    }
    if (dkLen !== 32) throw new Error("Expected 256-bit AES key length.");

    // AES-256-CBC parameters
    const encSeq = derParseChildren(pbes2[1].value);
    if (encSeq.length !== 2 || encSeq[0].tag !== 0x06 || encSeq[1].tag !== 0x04) {
      throw new Error("PBES2 cipher parameters are invalid.");
    }
    if (derDecodeOid(encSeq[0].value) !== OID_AES256_CBC) {
      throw new Error("Unsupported PBES2 cipher (expected AES-256-CBC).");
    }
    const iv = encSeq[1].value;
    if (iv.length !== 16) throw new Error("Invalid AES-CBC IV length.");
    const ciphertext = top[1].value;

    // Derive AES-256 key via hardware WebCrypto PBKDF2
    const pwdBytes = utf8Enc.encode(password);
    let aesKey;
    try {
      const baseKey = await subtle.importKey("raw", pwdBytes, "PBKDF2", false, ["deriveKey"]);
      aesKey = await subtle.deriveKey(
        { name: "PBKDF2", salt, iterations, hash: hashName },
        baseKey,
        { name: "AES-CBC", length: 256 },
        false,
        ["decrypt"]
      );
    } finally {
      pwdBytes.fill(0);
    }

    let pkcs8Bytes;
    try {
      const decBuf = await subtle.decrypt({ name: "AES-CBC", iv }, aesKey, ciphertext);
      pkcs8Bytes = new Uint8Array(decBuf);
    } catch (_) {
      throw new Error("Wrong password or corrupted private key file.");
    }

    try {
      // Extract modulus & exponent from inner PKCS#8 PrivateKeyInfo -> RSAPrivateKey
      const pki = derParseSequence(pkcs8Bytes);
      if (pki.length < 3 || pki[0].tag !== 0x02 || pki[1].tag !== 0x30 || pki[2].tag !== 0x04) {
        throw new Error("Decrypted PKCS#8 structure is invalid.");
      }
      const algInfo = derParseChildren(pki[1].value);
      if (!algInfo.length || algInfo[0].tag !== 0x06 || derDecodeOid(algInfo[0].value) !== OID_RSA_ENCRYPTION) {
        throw new Error("Decrypted private key is not an RSA key.");
      }
      const rsaSeq = derParseSequence(pki[2].value);
      if (rsaSeq.length < 9 || rsaSeq[1].tag !== 0x02 || rsaSeq[2].tag !== 0x02) {
        throw new Error("Decrypted RSAPrivateKey structure is invalid.");
      }
      const modulus = stripLeadingZeroByte(rsaSeq[1].value);
      const exponent = stripLeadingZeroByte(rsaSeq[2].value);

      if (bitLengthOfUnsignedBE(modulus) !== 4096 || modulus.length !== REQUIRED_RSA4096_BYTES) {
        throw new Error("GOAT production licenses require RSA-4096.");
      }

      const publicKeyFingerprint = await computePublicKeyFingerprint(modulus, exponent);
      const fpMap = trustedFingerprints || TRUSTED_PRODUCTION_KEY_FINGERPRINTS;
      const expectedFp = fpMap[pkg.keyId];
      if (!expectedFp) {
        throw new Error(`Signing Key ID '${pkg.keyId}' is not trusted for GOAT production.`);
      }
      if (publicKeyFingerprint !== expectedFp) {
        throw new Error("This private key does NOT match the trusted GOAT production public key.");
      }

      // Import into WebCrypto as non-extractable signing key
      const signingKey = await subtle.importKey(
        "pkcs8",
        pkcs8Bytes,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["sign"]
      );

      // Import public key for immediate post-sign self-verification
      const verifyKey = await subtle.importKey(
        "jwk",
        {
          kty: "RSA",
          n: bytesToBase64Url(modulus),
          e: bytesToBase64Url(exponent),
          alg: "RS256",
          ext: true,
        },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );

      return {
        keyId: pkg.keyId,
        publicKeyFingerprint,
        signingKey,
        verifyKey,
      };
    } finally {
      pkcs8Bytes.fill(0);
    }
  }

  // =========================================================================
  // ACTIVATION REQUEST V4 / V5 PARSER & DUAL-TPM VERIFIER
  // =========================================================================

  function readBoolFlag(line, expectedName) {
    const val = readField(line, expectedName);
    if (val === "1") return true;
    if (val === "0") return false;
    throw new Error(`Field '${expectedName}' must be 0 or 1.`);
  }

  async function verifyRsa2048Signature(modulus, exponent, messageBytes, signatureBytes, label) {
    if (modulus.length !== REQUIRED_RSA2048_BYTES || bitLengthOfUnsignedBE(modulus) !== REQUIRED_TPM_KEY_BITS) {
      throw new Error(`${label} public modulus is not RSA-2048.`);
    }
    if (exponent.length === 0 || exponent.length > 8) {
      throw new Error(`${label} public exponent is invalid.`);
    }
    if (signatureBytes.length !== REQUIRED_RSA2048_BYTES) {
      throw new Error(`${label} signature length is invalid.`);
    }
    const subtle = getSubtle();
    const pubKey = await subtle.importKey(
      "jwk",
      {
        kty: "RSA",
        n: bytesToBase64Url(modulus),
        e: bytesToBase64Url(exponent),
        alg: "RS256",
        ext: true,
      },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const ok = await subtle.verify("RSASSA-PKCS1-v1_5", pubKey, signatureBytes, messageBytes);
    if (!ok) {
      throw new Error(
        `${label} proof-of-possession signature is INVALID. The Activation Request may have been modified or fabricated.`
      );
    }
  }

  async function parseAndVerifyActivationRequest(text, options) {
    const checkFutureClock = !(options && options.checkFutureClock === false);
    if (!text || !text.trim()) {
      throw new Error("The Activation Request is empty.");
    }
    if (text.length > MAXIMUM_REQUEST_BYTES) {
      throw new Error("The Activation Request file size is invalid.");
    }
    const clean = text.startsWith("\ufeff") ? text.slice(1) : text;
    const normalized = clean.replace(/\r\n/g, "\n");
    if (normalized.includes("\r")) {
      throw new Error("The Activation Request contains invalid line endings.");
    }
    const lines = normalized.split("\n");
    while (lines.length && lines[lines.length - 1] === "") {
      lines.pop();
    }
    if (!lines.length) throw new Error("The Activation Request is empty.");

    const isV4 = lines[0] === REQUEST_HEADER_V4;
    const isV5 = lines[0] === REQUEST_HEADER_V5;
    const isV6 = lines[0] === REQUEST_HEADER_V6;
    if (!isV4 && !isV5 && !isV6) {
      throw new Error("Only TPM-signed RVTMate Activation Request V4, V5, or V6 files are accepted.");
    }
    const requestVersion = isV6 ? 6 : (isV5 ? 5 : 4);
    const expectedLines = isV6 ? 20 : (isV5 ? 19 : 17);
    if (lines.length !== expectedLines) {
      throw new Error(`Invalid Activation Request V${requestVersion} structure (expected ${expectedLines} lines, got ${lines.length}).`);
    }

    const requestId = readField(lines[1], "REQUEST_ID");
    const createdTicksStr = readField(lines[2], "CREATED_UTC_TICKS");
    if (!/^\d+$/.test(createdTicksStr)) throw new Error("Invalid CREATED_UTC_TICKS.");
    const createdUtcTicks = BigInt(createdTicksStr);

    const machineId = readField(lines[3], "MACHINE_ID");
    const machineFingerprintHash = readField(lines[4], "FINGERPRINT");
    const fingerprintVersion = readField(lines[5], "FINGERPRINT_VERSION");
    const tpmIdentityKeyFingerprint = readField(lines[6], "TPM_IDENTITY_KEY_FINGERPRINT");
    const tpmStateKeyFingerprint = readField(lines[7], "TPM_STATE_KEY_FINGERPRINT");
    const tpmIdentityKeySize = Number(readField(lines[8], "TPM_IDENTITY_KEY_SIZE"));
    const tpmStateKeySize = Number(readField(lines[9], "TPM_STATE_KEY_SIZE"));
    const tpmProvider = readField(lines[10], "TPM_PROVIDER");
    const idMod = base64ToBytes(readField(lines[11], "TPM_IDENTITY_PUBLIC_MODULUS"));
    const idExp = base64ToBytes(readField(lines[12], "TPM_IDENTITY_PUBLIC_EXPONENT"));
    const stMod = base64ToBytes(readField(lines[13], "TPM_STATE_PUBLIC_MODULUS"));
    const stExp = base64ToBytes(readField(lines[14], "TPM_STATE_PUBLIC_EXPONENT"));

    let trialEligibilityClosed = false;
    let trialConsumed = false;
    let tpmSpecVersion = "";
    let sigStart = 15;
    if (isV5 || isV6) {
      trialEligibilityClosed = readBoolFlag(lines[15], "TRIAL_ELIGIBILITY_CLOSED");
      trialConsumed = readBoolFlag(lines[16], "TRIAL_CONSUMED");
      if (trialConsumed && !trialEligibilityClosed) {
        throw new Error("The signed trial status is inconsistent.");
      }
      sigStart = 17;
    }
    if (isV6) {
      tpmSpecVersion = readField(lines[17], "TPM_SPEC_VERSION");
      if (tpmSpecVersion !== "2.0" && tpmSpecVersion !== "1.2" && tpmSpecVersion !== "NONE") {
        throw new Error("The Activation Request TPM_SPEC_VERSION is invalid.");
      }
      sigStart = 18;
    }

    const idSig = base64ToBytes(readField(lines[sigStart], "TPM_IDENTITY_SIGNATURE"));
    const stSig = base64ToBytes(readField(lines[sigStart + 1], "TPM_STATE_SIGNATURE"));

    if (!REQ_ID_RE.test(requestId)) throw new Error("Activation Request ID is invalid.");
    if (createdUtcTicks <= 0n || createdUtcTicks > DOTNET_MAX_TICKS) {
      throw new Error("Activation Request creation time is invalid.");
    }
    if (checkFutureClock) {
      const nowTicks = utcNowDotNetTicks();
      if (createdUtcTicks > nowTicks + 10n * 60n * TICKS_PER_SECOND) {
        throw new Error("Activation Request creation time is unexpectedly in the future.");
      }
    }
    if (!MACHINE_ID_RE.test(machineId)) throw new Error("Machine ID is invalid.");
    if (!SHA256_RE.test(machineFingerprintHash)) throw new Error("Machine fingerprint is invalid.");
    if (fingerprintVersion !== "1") throw new Error("Fingerprint version is unsupported.");
    if (!SHA256_RE.test(tpmIdentityKeyFingerprint) || !SHA256_RE.test(tpmStateKeyFingerprint)) {
      throw new Error("TPM key fingerprint is invalid.");
    }
    if (tpmIdentityKeyFingerprint === tpmStateKeyFingerprint) {
      throw new Error("The two TPM key fingerprints must be different.");
    }
    if (tpmIdentityKeySize !== REQUIRED_TPM_KEY_BITS || tpmStateKeySize !== REQUIRED_TPM_KEY_BITS) {
      throw new Error("Both TPM activation-proof keys must be RSA-2048.");
    }
    const isNoTpmEnterprise = isV6 && tpmSpecVersion === "NONE";
    const expectedProvider = isNoTpmEnterprise ? ENTERPRISE_SOFTWARE_KSP_PROVIDER : REQUIRED_TPM_PROVIDER;
    if (tpmProvider !== expectedProvider) {
      throw new Error("Key storage provider is not trusted for this security mode.");
    }

    const computedIdFp = await computePublicKeyFingerprint(idMod, idExp);
    const computedStFp = await computePublicKeyFingerprint(stMod, stExp);
    if (computedIdFp !== tpmIdentityKeyFingerprint) {
      throw new Error("TPM Identity public key does not match its signed fingerprint.");
    }
    if (computedStFp !== tpmStateKeyFingerprint) {
      throw new Error("TPM State Anchor public key does not match its signed fingerprint.");
    }
    if (computedIdFp === computedStFp) {
      throw new Error("TPM activation-proof public keys must be independent.");
    }

    const canonicalBody = utf8Enc.encode(lines.slice(0, sigStart).join("\n"));
    await verifyRsa2048Signature(idMod, idExp, canonicalBody, idSig, "TPM Identity");
    await verifyRsa2048Signature(stMod, stExp, canonicalBody, stSig, "TPM State Anchor");

    const devKeyRaw = utf8Enc.encode(
      `${machineId}|${machineFingerprintHash}|${tpmIdentityKeyFingerprint}|${tpmStateKeyFingerprint}`
    );
    const deviceHistoryKey = bytesToHexUpper(new Uint8Array(await getSubtle().digest("SHA-256", devKeyRaw)));

    return {
      requestVersion,
      hasSignedTrialStatus: requestVersion >= 5,
      hasSignedTpmSpecVersion: requestVersion >= 6,
      tpmSpecVersion,
      isLegacyTpm12: tpmSpecVersion === "1.2",
      isNoTpmEnterprise,
      trialEligibilityClosed,
      trialConsumed,
      requestId,
      createdUtcTicks,
      machineId,
      machineFingerprintHash,
      fingerprintVersion,
      tpmIdentityKeyFingerprint,
      tpmStateKeyFingerprint,
      tpmProvider,
      deviceHistoryKey,
    };
  }

  // =========================================================================
  // LICENSE PAYLOAD V3 ENCODING & RSA-4096 SIGNING
  // =========================================================================

  function normalizeRevitVersions(versions) {
    if (!Array.isArray(versions) || versions.length === 0) {
      throw new Error("Select at least one Revit version.");
    }
    const set = new Set();
    for (const v of versions) {
      const norm = String(v).trim();
      if (!norm) continue;
      if (!SUPPORTED_REVIT_VERSIONS.includes(norm)) {
        throw new Error(`Unsupported Revit version '${norm}'.`);
      }
      set.add(norm);
    }
    if (set.size === 0) throw new Error("Select at least one Revit version.");
    return Array.from(set).sort();
  }

  async function issueLicense({
    unlockedKey,
    customerName,
    activationRequest,
    licenseType,
    expiryDateYyyyMmDd,
    allowedRevitVersions,
    issuedUtcTicksOverride,
    allowEnterpriseNoTpm = false,
  }) {
    if (!unlockedKey || !unlockedKey.signingKey) {
      throw new Error("Unlock your production private key first.");
    }
    if (!activationRequest) {
      throw new Error("Load and verify an Activation Request first.");
    }
    const customer = (customerName || "").trim();
    if (!customer) {
      throw new Error("Customer / Company name is required.");
    }

    const normType = (licenseType || "").trim().toUpperCase();
    const nowTicks = issuedUtcTicksOverride !== undefined ? BigInt(issuedUtcTicksOverride) : utcNowDotNetTicks();
    let expiresTicks = 0n;

    if (normType === "TRIAL") {
      if (!activationRequest.hasSignedTrialStatus) {
        throw new Error("Free Trial requires a TPM-signed Activation Request V5 or V6.");
      }
      if (activationRequest.trialEligibilityClosed || activationRequest.trialConsumed) {
        throw new Error("FREE TRIAL ALREADY USED: This device is no longer eligible for a free trial.");
      }
      expiresTicks = nowTicks + FIXED_TRIAL_TICKS;
    } else if (normType === "PERPETUAL") {
      expiresTicks = 0n;
    } else if (normType === "SUBSCRIPTION") {
      expiresTicks = dateStringEndOfDayDotNetTicks(expiryDateYyyyMmDd);
      if (expiresTicks <= nowTicks) {
        throw new Error("Expiry date must be later than current UTC time.");
      }
    } else {
      throw new Error("License type must be TRIAL, SUBSCRIPTION, or PERPETUAL.");
    }

    const isNoTpmEnterprise = Boolean(activationRequest.isNoTpmEnterprise);
    if (isNoTpmEnterprise && !allowEnterpriseNoTpm) {
      throw new Error(
        "ENTERPRISE NO-TPM APPROVAL REQUIRED: This request is from a workstation without hardware TPM. Explicit owner approval is required to sign License V4 (SOFTWARE_KSP)."
      );
    }

    const normVersions = normalizeRevitVersions(allowedRevitVersions);
    const licenseId = randomUuidHexUpper();
    const keyId = normalizeKeyId(unlockedKey.keyId);
    const payloadHeader = isNoTpmEnterprise ? PAYLOAD_HEADER_V4 : PAYLOAD_HEADER_V3;
    const schemaVersion = isNoTpmEnterprise ? SCHEMA_VERSION_V4 : SCHEMA_VERSION_V3;
    const securityMode = isNoTpmEnterprise ? SECURITY_MODE_SOFTWARE_KSP : SECURITY_MODE_TPM;

    const payloadLines = [
      payloadHeader,
      `SCHEMA=${utf8ToBase64(schemaVersion)}`,
      `LICENSE_ID=${utf8ToBase64(licenseId)}`,
      `KEY_ID=${utf8ToBase64(keyId)}`,
      `CUSTOMER=${utf8ToBase64(customer)}`,
      `MACHINE_ID=${utf8ToBase64(activationRequest.machineId)}`,
      `FINGERPRINT=${utf8ToBase64(activationRequest.machineFingerprintHash)}`,
      `TPM_IDENTITY_KEY_FINGERPRINT=${utf8ToBase64(activationRequest.tpmIdentityKeyFingerprint)}`,
      `TPM_STATE_KEY_FINGERPRINT=${utf8ToBase64(activationRequest.tpmStateKeyFingerprint)}`,
      `LICENSE_TYPE=${utf8ToBase64(normType)}`,
      `ISSUED_UTC_TICKS=${nowTicks.toString()}`,
      `EXPIRES_UTC_TICKS=${expiresTicks.toString()}`,
      `REVIT_VERSIONS=${utf8ToBase64(normVersions.join(";"))}`,
    ];
    if (isNoTpmEnterprise) {
      payloadLines.push(`SECURITY_MODE=${utf8ToBase64(securityMode)}`);
    }
    const payloadBytes = utf8Enc.encode(payloadLines.join("\n"));

    const subtle = getSubtle();
    const sigBuf = await subtle.sign("RSASSA-PKCS1-v1_5", unlockedKey.signingKey, payloadBytes);
    const sigBytes = new Uint8Array(sigBuf);
    if (sigBytes.length !== REQUIRED_RSA4096_BYTES) {
      throw new Error("Generated RSA signature size is invalid.");
    }

    // Immediate self-verification
    const verified = await subtle.verify("RSASSA-PKCS1-v1_5", unlockedKey.verifyKey, sigBytes, payloadBytes);
    if (!verified) {
      throw new Error("Generated license failed internal RSA-4096 self-verification.");
    }

    const licenseText = [
      SIGNED_LICENSE_HEADER,
      `KEY_ID=${keyId}`,
      `PAYLOAD=${bytesToBase64(payloadBytes)}`,
      `SIGNATURE=${bytesToBase64(sigBytes)}`,
    ].join("\n");

    return {
      licenseText,
      licenseId,
      keyId,
      publicKeyFingerprint: unlockedKey.publicKeyFingerprint,
      issuedUtcTicks: nowTicks,
      expiresUtcTicks: expiresTicks,
      licenseType: normType,
      schemaVersion,
      securityMode,
      customerName: customer,
      machineId: activationRequest.machineId,
      revitVersions: normVersions,
    };
  }

  // =========================================================================
  // PURE-JS UNCOMPRESSED ZIP BUILDER (FOR BATCH MODE — ZERO DEPENDENCIES)
  // =========================================================================

  const CRC32_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function buildZipArchive(entries) {
    // entries: [{ path: "folder/RVTMate.lic", data: Uint8Array }]
    const localParts = [];
    const centralParts = [];
    let offset = 0;

    for (const entry of entries) {
      const nameBytes = utf8Enc.encode(entry.path);
      const data = entry.data instanceof Uint8Array ? entry.data : utf8Enc.encode(String(entry.data));
      const crc = crc32(data);

      const localHeader = new Uint8Array(30 + nameBytes.length);
      const lv = new DataView(localHeader.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true); // UTF-8 flag
      lv.setUint16(8, 0, true); // store (no compression)
      lv.setUint16(10, 0, true);
      lv.setUint16(12, 0x5421, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);
      localHeader.set(nameBytes, 30);

      localParts.push(localHeader, data);

      const centralHeader = new Uint8Array(46 + nameBytes.length);
      const cv = new DataView(centralHeader.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true);
      cv.setUint16(14, 0x5421, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      centralHeader.set(nameBytes, 46);

      centralParts.push(centralHeader);
      offset += localHeader.length + data.length;
    }

    let centralSize = 0;
    for (const p of centralParts) centralSize += p.length;

    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, entries.length, true);
    ev.setUint16(10, entries.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    const totalLen = offset + centralSize + eocd.length;
    const out = new Uint8Array(totalLen);
    let pos = 0;
    for (const p of localParts) { out.set(p, pos); pos += p.length; }
    for (const p of centralParts) { out.set(p, pos); pos += p.length; }
    out.set(eocd, pos);
    return out;
  }

  return {
    SUPPORTED_REVIT_VERSIONS,
    TRUSTED_PRODUCTION_KEY_FINGERPRINTS,
    FIXED_TRIAL_TICKS,
    utcNowDotNetTicks,
    dotNetTicksToDate,
    formatUtcTicks,
    dateStringEndOfDayDotNetTicks,
    computePublicKeyFingerprint,
    parsePrivateKeyFileText,
    unlockPrivateKey,
    parseAndVerifyActivationRequest,
    issueLicense,
    buildZipArchive,
  };
});
