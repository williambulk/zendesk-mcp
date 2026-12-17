import crypto from "node:crypto";

export const STANDARD_WEBHOOK_SECRET_PREFIX = "whsec_";
export const MIN_SIGNING_SECRET_BYTES = 24;
export const MAX_SIGNING_SECRET_BYTES = 64;

const STRICT_BASE64_REGEX = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export interface ValidatedWebhookSecret {
  raw: string;
  keyBytes: Buffer;
}

/**
 * Validates an OpenAI MCP Events / Standard Webhooks signing secret.
 * Must have a `whsec_` prefix followed by valid standard base64 decoding to 24-64 bytes.
 */
export function validateStandardWebhookSecret(secret: unknown): ValidatedWebhookSecret {
  if (typeof secret !== "string" || !secret.startsWith(STANDARD_WEBHOOK_SECRET_PREFIX)) {
    throw new Error(
      `Webhook signing secret must be a string prefixed with "${STANDARD_WEBHOOK_SECRET_PREFIX}".`
    );
  }

  const encoded = secret.slice(STANDARD_WEBHOOK_SECRET_PREFIX.length);
  if (!encoded || !STRICT_BASE64_REGEX.test(encoded)) {
    throw new Error("Webhook signing secret must contain valid base64 after the whsec_ prefix.");
  }

  const keyBytes = Buffer.from(encoded, "base64");
  // Confirm canonical base64 round-trip to reject trailing non-zero padding bits
  if (keyBytes.toString("base64") !== encoded) {
    throw new Error("Webhook signing secret base64 encoding is not canonical.");
  }

  if (
    keyBytes.length < MIN_SIGNING_SECRET_BYTES ||
    keyBytes.length > MAX_SIGNING_SECRET_BYTES
  ) {
    throw new Error(
      `Webhook signing secret must decode to ${MIN_SIGNING_SECRET_BYTES}-${MAX_SIGNING_SECRET_BYTES} bytes (got ${keyBytes.length}).`
    );
  }

  return { raw: secret, keyBytes };
}

/**
 * Signs a webhook payload per the Standard Webhooks specification:
 * HMAC-SHA256(key, "${webhookId}.${timestampSeconds}.${body}") -> "v1,<base64>".
 * Supports multiple space-separated signatures for secret rotation windows.
 */
export function signStandardWebhookPayload(options: {
  webhookId: string;
  timestampSeconds: number;
  body: string;
  secrets: readonly string[];
}): string {
  const { webhookId, timestampSeconds, body, secrets } = options;
  if (!webhookId) {
    throw new Error("webhookId must be a non-empty string.");
  }
  if (!Number.isInteger(timestampSeconds) || timestampSeconds <= 0) {
    throw new Error("timestampSeconds must be a positive integer.");
  }
  if (secrets.length === 0) {
    throw new Error("At least one signing secret is required.");
  }

  const signedContent = `${webhookId}.${timestampSeconds}.${body}`;
  const signatures: string[] = [];

  for (const secret of secrets) {
    const { keyBytes } = validateStandardWebhookSecret(secret);
    const mac = crypto
      .createHmac("sha256", keyBytes)
      .update(signedContent, "utf8")
      .digest("base64");
    signatures.push(`v1,${mac}`);
  }

  return signatures.join(" ");
}

/**
 * Verifies a Standard Webhooks signature header (for testing and diagnostics).
 */
export function verifyStandardWebhookSignature(options: {
  webhookId: string;
  timestampSeconds: string;
  signatureHeader: string;
  body: string;
  secret: string;
}): boolean {
  const { webhookId, timestampSeconds, signatureHeader, body, secret } = options;
  if (!webhookId || !timestampSeconds || !signatureHeader) return false;
  let keyBytes: Buffer;
  try {
    keyBytes = validateStandardWebhookSecret(secret).keyBytes;
  } catch {
    return false;
  }

  const signedContent = `${webhookId}.${timestampSeconds}.${body}`;
  const expected = crypto
    .createHmac("sha256", keyBytes)
    .update(signedContent, "utf8")
    .digest("base64");
  const expectedBuf = Buffer.from(expected, "utf8");

  for (const token of signatureHeader.trim().split(/\s+/)) {
    const commaIdx = token.indexOf(",");
    if (commaIdx <= 0) continue;
    const version = token.slice(0, commaIdx);
    const candidate = token.slice(commaIdx + 1);
    if (version !== "v1" || !candidate) continue;
    const candidateBuf = Buffer.from(candidate, "utf8");
    if (
      candidateBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(candidateBuf, expectedBuf)
    ) {
      return true;
    }
  }
  return false;
}

export interface ZendeskSignatureVerificationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Verifies Zendesk's native webhook signature headers:
 *   X-Zendesk-Webhook-Signature = base64(HMAC-SHA256(secret, timestamp + rawBody))
 *   X-Zendesk-Webhook-Signature-Timestamp = ISO-8601 timestamp
 * Enforces constant-time comparison and a bounded replay timestamp window.
 */
export function verifyZendeskWebhookSignature(options: {
  rawBody: Buffer;
  signatureHeader: string | undefined;
  timestampHeader: string | undefined;
  signingSecrets: readonly string[];
  maxSkewMs?: number;
  nowMs?: number;
}): ZendeskSignatureVerificationResult {
  const {
    rawBody,
    signatureHeader,
    timestampHeader,
    signingSecrets,
    maxSkewMs = 5 * 60 * 1000,
    nowMs = Date.now(),
  } = options;

  if (signingSecrets.length === 0) {
    return { valid: false, reason: "no_signing_secret_configured" };
  }

  const sig = signatureHeader?.trim();
  const ts = timestampHeader?.trim();
  if (!sig || !ts) {
    return { valid: false, reason: "missing_signature_headers" };
  }

  const parsedTsMs = Date.parse(ts);
  if (!Number.isFinite(parsedTsMs)) {
    return { valid: false, reason: "invalid_timestamp" };
  }

  if (Math.abs(nowMs - parsedTsMs) > maxSkewMs) {
    return { valid: false, reason: "timestamp_out_of_window" };
  }

  const sigBuf = Buffer.from(sig, "utf8");
  const tsBuf = Buffer.from(ts, "utf8");
  const signedPayload = Buffer.concat([tsBuf, rawBody]);

  for (const secret of signingSecrets) {
    if (!secret) continue;
    const expected = crypto
      .createHmac("sha256", Buffer.from(secret, "utf8"))
      .update(signedPayload)
      .digest("base64");
    const expectedBuf = Buffer.from(expected, "utf8");
    if (
      sigBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(sigBuf, expectedBuf)
    ) {
      return { valid: true };
    }
  }

  return { valid: false, reason: "signature_mismatch" };
}

/**
 * Computes a Zendesk-compatible webhook signature (useful for tests and local verification tools).
 */
export function computeZendeskWebhookSignature(
  timestampIso: string,
  rawBody: string | Buffer,
  signingSecret: string
): string {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
  return crypto
    .createHmac("sha256", Buffer.from(signingSecret, "utf8"))
    .update(Buffer.concat([Buffer.from(timestampIso, "utf8"), bodyBuf]))
    .digest("base64");
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}
