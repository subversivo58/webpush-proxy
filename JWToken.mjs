/**
 * @file JWToken.mjs
 * @description Implements Ed25519 key management and JWT creation, decoding, verification, expiration checks, and renewal.
 * @license The MIT License (MIT) - [https://github.com/subversivo58/webpush-proxy/blob/main/LICENSE]
 * @copyright Copyright (c) 2026 Lauro Moraes - [https://github.com/subversivo58]
 * @version 0.1.0 [development stage] - [https://github.com/subversivo58/webpush-proxy/blob/main/VERSIONING.md]
 */
/** UTF-8 encoder shared by JWT JSON and signature operations. @type {TextEncoder} */
const encoder = new TextEncoder();
/** UTF-8 decoder shared by JWT JSON operations. @type {TextDecoder} */
const decoder = new TextDecoder();

/** Web Crypto key and signature algorithm used by this module. @constant {string} */
const ALGORITHM = "Ed25519";
/** JOSE algorithm identifier corresponding to Ed25519 signatures. @constant {string} */
const JWT_ALGORITHM = "EdDSA";

export class JWToken {
  /**
   * Creates a JWT manager with optional default issuer, audience, and clock tolerance.
   * @param {Object} [options]
   * @param {string} [options.issuer] Expected issuer used by verify().
   * @param {string} [options.audience] Expected audience used by verify().
   * @param {number} [options.clockSkewSeconds=0] Non-negative clock tolerance in seconds.
   */
  constructor({
    issuer,
    audience,
    clockSkewSeconds = 0
  } = {}) {
    this.issuer = issuer;
    this.audience = audience;
    this.clockSkewSeconds = clockSkewSeconds;

    this.keys = new Map();
  }

  // --------------------------------------------------
  // Utilitários
  // --------------------------------------------------

  /**
   * Encodes binary data as unpadded Base64URL.
   * @param {Uint8Array|ArrayBuffer} data Bytes or an ArrayBuffer to encode.
   * @returns {string} Base64URL representation.
   */
  static base64UrlEncode(data) {
    const bytes = data instanceof Uint8Array
      ? data
      : new Uint8Array(data);

    let binary = "";

    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }

    return btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }

  /**
   * Decodes a Base64URL string into a byte array.
   * @param {string} value Encoded Base64URL data.
   * @returns {Uint8Array} Decoded bytes.
   */
  static base64UrlDecode(value) {
    const base64 = value
      .replace(/-/g, "+")
      .replace(/_/g, "/");

    const padded = base64.padEnd(
      Math.ceil(base64.length / 4) * 4,
      "="
    );

    const binary = atob(padded);

    return Uint8Array.from(
      binary,
      character => character.charCodeAt(0)
    );
  }

  /**
   * Serializes a value as JSON and encodes it as Base64URL.
   * @param {*} value JSON-serializable value.
   * @returns {string} Encoded JSON.
   */
  static encodeJSON(value) {
    return JWToken.base64UrlEncode(
      encoder.encode(JSON.stringify(value))
    );
  }

  /**
   * Decodes Base64URL data and parses the resulting JSON.
   * @param {string} value Encoded JSON.
   * @returns {*} Parsed JSON value.
   * @throws {Error} If decoding or JSON parsing fails.
   */
  static decodeJSON(value) {
    return JSON.parse(
      decoder.decode(
        JWToken.base64UrlDecode(value)
      )
    );
  }

  /**
   * Creates an Error carrying a machine-readable name and code.
   * @param {string} code Error identifier.
   * @param {string} message Human-readable error message.
   * @returns {Error} Error with name and code set to code.
   */
  static createError(code, message) {
    const error = new Error(message);
    error.name = code;
    error.code = code;
    return error;
  }

  // --------------------------------------------------
  // Geração de chaves
  // --------------------------------------------------

  /**
   * Generates an Ed25519 key pair and optionally stores it under a key identifier.
   * @param {Object} [options]
   * @param {string} [options.keyId] Identifier used to store the generated keys.
   * @param {boolean} [options.extractable=true] Whether Web Crypto permits key export.
   * @returns {Promise<{publicKey: CryptoKey, privateKey: CryptoKey}>} Generated key pair.
   * @throws {Error} If keyId already exists.
   */
  async generateKeys({
    keyId,
    extractable = true
  } = {}) {
    if (keyId && this.keys.has(keyId)) {
      throw new Error(`O keyId "${keyId}" já existe.`);
    }

    const pair = await crypto.subtle.generateKey(
      {
        name: ALGORITHM
      },
      extractable,
      ["sign", "verify"]
    );

    if (keyId) {
      this.keys.set(keyId, {
        publicKey: pair.publicKey,
        privateKey: pair.privateKey
      });
    }

    return {
      publicKey: pair.publicKey,
      privateKey: pair.privateKey
    };
  }

  // --------------------------------------------------
  // Importação de chaves
  // --------------------------------------------------

  /**
   * Imports an Ed25519 public or private key and stores it under keyId.
   * @param {Object} options Import configuration.
   * @param {string} options.keyId Key identifier.
   * @param {"public"|"private"} options.type Key type.
   * @param {string|JsonWebKey} options.keyData Base64URL-encoded DER data or JWK.
   * @param {"pkcs8"|"spki"|"jwk"} [options.format="pkcs8"] Web Crypto import format.
   * @param {boolean} [options.extractable=false] Whether the imported key can be exported.
   * @returns {Promise<CryptoKey>} Imported key.
   * @throws {Error} If required values, key type, or format are invalid, or import fails.
   */
  async importKey({
    keyId,
    type,
    keyData,
    format = "pkcs8",
    extractable = false
  }) {
    if (!keyId) {
      throw new Error("keyId é obrigatório.");
    }

    if (!["public", "private"].includes(type)) {
      throw new Error("Tipo de chave inválido.");
    }

    const expectedFormat = type === "private"
      ? ["pkcs8", "jwk"]
      : ["spki", "jwk"];

    if (!expectedFormat.includes(format)) {
      throw new Error("Formato incompatível com o tipo de chave.");
    }

    const key = await crypto.subtle.importKey(
      format,
      format === "jwk"
        ? keyData
        : JWToken.base64UrlDecode(keyData),
      {
        name: ALGORITHM
      },
      extractable,
      type === "private" ? ["sign"] : ["verify"]
    );

    const entry = this.keys.get(keyId) || {};

    entry[type === "private" ? "privateKey" : "publicKey"] = key;

    this.keys.set(keyId, entry);

    return key;
  }

  // --------------------------------------------------
  // Exportação de chaves
  // --------------------------------------------------

  /**
   * Exports an extractable CryptoKey in JWK or Base64URL-encoded DER format.
   * @param {Object} options Export configuration.
   * @param {CryptoKey} options.key Key to export.
   * @param {"pkcs8"|"spki"|"jwk"} options.format Export format.
   * @returns {Promise<JsonWebKey|string>} JWK object or Base64URL-encoded key data.
   * @throws {Error} If the key is missing, non-extractable, or the format is unsupported.
   */
  async exportKey({
    key,
    format
  }) {
    if (!key) {
      throw new Error("Chave não informada.");
    }

    if (!key.extractable) {
      throw new Error("A chave não permite exportação.");
    }

    if (!["pkcs8", "spki", "jwk"].includes(format)) {
      throw new Error("Formato de exportação inválido.");
    }

    const exported = await crypto.subtle.exportKey(
      format,
      key
    );

    if (format === "jwk") {
      return exported;
    }

    return JWToken.base64UrlEncode(exported);
  }

  // --------------------------------------------------
  // Assinatura
  // --------------------------------------------------

  /**
   * Creates a compact JWT signed with an Ed25519 private key (JOSE algorithm EdDSA).
   * @param {Object} options Signing configuration.
   * @param {Object} options.payload JWT claims.
   * @param {string} options.keyId Key identifier written to the JWT header.
   * @param {CryptoKey} [options.privateKey] Private key; defaults to the stored key for keyId.
   * @returns {Promise<string>} Signed compact JWT.
   * @throws {Error} If the payload, key identifier, or private key is invalid, or signing fails.
   */
  async sign({
    payload,
    keyId,
    privateKey
  }) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      throw new Error("Payload JWT inválido.");
    }

    if (!keyId) {
      throw new Error("keyId é obrigatório.");
    }

    const key = privateKey ||
      this.keys.get(keyId)?.privateKey;

    if (!key || key.type !== "private" ||
        key.algorithm?.name !== ALGORITHM) {
      throw new Error("Chave privada Ed25519 inválida.");
    }

    const header = {
      alg: JWT_ALGORITHM,
      typ: "JWT",
      kid: keyId
    };

    const encodedHeader = JWToken.encodeJSON(header);
    const encodedPayload = JWToken.encodeJSON(payload);

    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const signature = await crypto.subtle.sign(
      {
        name: ALGORITHM
      },
      key,
      encoder.encode(signingInput)
    );

    return `${signingInput}.${JWToken.base64UrlEncode(signature)}`;
  }

  // --------------------------------------------------
  // Decodificação
  // --------------------------------------------------

  /**
   * Decodes the header and payload of a compact JWT without verifying its signature.
   * @param {string} token Compact JWT.
   * @returns {{header: Object, payload: Object}} Decoded JWT components.
   * @throws {Error} If token structure or encoded JSON is invalid.
   * @description The decoded claims must not be trusted until verify() succeeds.
   */
  decode(token) {
    if (typeof token !== "string") {
      throw new Error("JWT inválido.");
    }

    const parts = token.split(".");

    if (parts.length !== 3) {
      throw new Error("Estrutura JWT inválida.");
    }

    try {
      return {
        header: JWToken.decodeJSON(parts[0]),
        payload: JWToken.decodeJSON(parts[1])
      };
    } catch {
      throw new Error("Não foi possível decodificar o JWT.");
    }
  }

  // --------------------------------------------------
  // Verificação
  // --------------------------------------------------

  /**
   * Validates JWT structure, claims, time constraints, and Ed25519 signature.
   * @param {Object} options Verification configuration.
   * @param {string} options.token Compact JWT to verify.
   * @param {CryptoKey} [options.publicKey] Public key; defaults to the stored key identified by kid.
   * @param {string} [options.issuer=this.issuer] Expected issuer.
   * @param {string} [options.audience=this.audience] Expected audience.
   * @param {number} [options.clockSkewSeconds=this.clockSkewSeconds] Clock tolerance in seconds.
   * @param {number} [options.now=Date.now()] Current time in milliseconds.
   * @returns {Promise<boolean>} True when all checks pass.
   * @throws {Error} If the token, claims, temporal constraints, key, or signature is invalid.
   */
  async verify({
    token,
    publicKey,
    issuer = this.issuer,
    audience = this.audience,
    clockSkewSeconds = this.clockSkewSeconds,
    now = Date.now()
  }) {
    const { header, payload } = this.decode(token);

    if (header.alg !== JWT_ALGORITHM || header.typ !== "JWT") {
      throw new Error("Algoritmo ou tipo de JWT inválido.");
    }

    if (!header.kid) {
      throw new Error("JWT sem identificação de chave (kid).");
    }

    const key = publicKey ||
      this.keys.get(header.kid)?.publicKey;

    if (!key || key.type !== "public" ||
        key.algorithm?.name !== ALGORITHM) {
      throw new Error("Chave pública Ed25519 não encontrada.");
    }

    if (typeof payload.iss !== "string" ||
        typeof payload.sub !== "string" && typeof payload.sub !== "number" ||
        typeof payload.aud !== "string" && !Array.isArray(payload.aud) ||
        typeof payload.iat !== "number" ||
        typeof payload.exp !== "number") {
      throw new Error("Claims obrigatórios ausentes ou inválidos.");
    }

    if (issuer && payload.iss !== issuer) {
      throw new Error("Issuer inválido.");
    }

    if (audience) {
      const audiences = Array.isArray(payload.aud)
        ? payload.aud
        : [payload.aud];

      if (!audiences.includes(audience)) {
        throw new Error("Audience inválida.");
      }
    }

    const nowSeconds = Math.floor(now / 1000);
    const skew = Math.max(0, clockSkewSeconds);

    if (payload.iat > nowSeconds + skew) {
      throw new Error("JWT emitido no futuro.");
    }

    if (payload.exp <= nowSeconds - skew) {
      throw new Error("JWT expirado.");
    }

    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== "number") {
        throw new Error("Claim nbf inválida.");
      }

      if (payload.nbf > nowSeconds + skew) {
        throw new Error("JWT ainda não está válido.");
      }
    }

    const parts = token.split(".");
    const signingInput = `${parts[0]}.${parts[1]}`;

    const signature = JWToken.base64UrlDecode(parts[2]);

    const valid = await crypto.subtle.verify(
      {
        name: ALGORITHM
      },
      key,
      signature,
      encoder.encode(signingInput)
    );

    if (!valid) {
      throw new Error("Assinatura JWT inválida.");
    }

    return true;
  }

  // --------------------------------------------------
  // Verificação de expiração
  // --------------------------------------------------

  /**
   * Checks the exp claim using server time plus monotonic elapsed time when supplied.
   * Falls back to Date.now() when a valid server-time reference is unavailable.
   * @param {string} token Compact JWT to inspect.
   * @param {Object} [options]
   * @param {number} [options.serverTime] Server timestamp in milliseconds when received.
   * @param {number} [options.receivedMonotonic] Monotonic timestamp captured with serverTime.
   * @param {number} [options.monotonicNow] Current monotonic timestamp; defaults to performance.now().
   * @returns {boolean} True when the token has expired.
   * @throws {Error} If token decoding fails or exp is not numeric.
   */
  isExpired(token, {
    serverTime,
    receivedMonotonic,
    monotonicNow
  } = {}) {
    const { payload } = this.decode(token);

    if (typeof payload.exp !== "number") {
      throw new Error("JWT sem claim exp válida.");
    }

    let currentTime;

    if (
      Number.isFinite(serverTime) &&
      Number.isFinite(receivedMonotonic)
    ) {
      const elapsed = (
        Number.isFinite(monotonicNow)
          ? monotonicNow
          : performance.now()
      ) - receivedMonotonic;

      currentTime = serverTime + elapsed;
    } else {
      currentTime = Date.now();
    }

    return currentTime >= payload.exp * 1000;
  }

  // --------------------------------------------------
  // Renovação
  // --------------------------------------------------

  /**
   * Requests a replacement JWT and verifies the returned token before returning it.
   * Sends the current token as a Bearer credential using an HTTP POST request.
   * @param {Object} options Renewal configuration.
   * @param {string} options.url Renewal endpoint URL.
   * @param {string} options.token Current JWT.
   * @param {Object} [options.fetchOptions={}] Additional fetch options and headers.
   * @returns {Promise<string>} Verified replacement JWT.
   * @throws {Error} With code INVALID_TOKEN, OAUTH_EXPIRED, NETWORK_ERROR, or SERVER_ERROR on failure.
   */
  async refresh({
    url,
    token,
    fetchOptions = {}
  }) {
    if (!url) {
      throw new Error("URL de renovação não informada.");
    }

    if (!token) {
      throw JWToken.createError(
        "INVALID_TOKEN",
        "JWT atual não informado."
      );
    }

    let response;

    try {
      response = await fetch(url, {
        ...fetchOptions,
        method: "POST",
        headers: {
          ...fetchOptions.headers,
          Authorization: `Bearer ${token}`
        }
      });
    } catch (error) {
      throw JWToken.createError(
        "NETWORK_ERROR",
        "Falha de comunicação com o servidor."
      );
    }

    let data;

    try {
      data = await response.json();
    } catch {
      data = {};
    }

    if (!response.ok) {
      const code = data.code || data.error;

      if (code === "OAUTH_EXPIRED") {
        throw JWToken.createError(
          "OAUTH_EXPIRED",
          "A sessão OAuth expirou."
        );
      }

      if (
        code === "INVALID_TOKEN" ||
        response.status === 401 ||
        response.status === 403
      ) {
        throw JWToken.createError(
          "INVALID_TOKEN",
          "O JWT atual é inválido."
        );
      }

      throw JWToken.createError(
        "SERVER_ERROR",
        "O servidor não conseguiu renovar o JWT."
      );
    }

    if (typeof data.token !== "string") {
      throw JWToken.createError(
        "SERVER_ERROR",
        "Resposta do servidor não contém um JWT válido."
      );
    }

    try {
      await this.verify({
        token: data.token
      });
    } catch (error) {
      throw JWToken.createError(
        "INVALID_TOKEN",
        `O novo JWT não passou na verificação: ${error.message}`
      );
    }

    return data.token;
  }
}
