import crypto from "node:crypto";
import dns from "node:dns";
import https from "node:https";
import net from "node:net";
import { signStandardWebhookPayload, timingSafeEqualString } from "./signing.js";
import {
  CallbackEndpointError,
  CallbackHttpRequest,
  CallbackHttpResponse,
  CallbackHttpTransport,
} from "./types.js";

const MAX_RESPONSE_BODY_BYTES = 64 * 1024; // 64 KiB cap on untrusted callback responses

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    value = ((value << 8) | num) >>> 0;
  }
  return value;
}

function ipv4InCidr(ipUint32: number, baseIp: string, prefixLen: number): boolean {
  const base = parseIpv4ToUint32(baseIp);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint32 & mask) === (base & mask);
}

const BLOCKED_IPV4_CIDRS: readonly [string, number][] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10], // CGNAT / Tailscale
  ["127.0.0.0", 8],
  ["169.254.0.0", 16], // Link-local & cloud metadata
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4], // Multicast
  ["240.0.0.0", 4], // Reserved & broadcast
];

function parseIpv6Groups(rawIp: string): number[] | null {
  const ip = rawIp.toLowerCase().split("%")[0]; // Strip zone index if present
  if (!ip) return null;

  // Handle IPv4-embedded IPv6 tail (e.g. ::ffff:127.0.0.1)
  let normalized = ip;
  const lastColon = ip.lastIndexOf(":");
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4ToUint32(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split("::");
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const right =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(":")
      : [];

  let groupsStr: string[];
  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groupsStr = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    if (left.length !== 8) return null;
    groupsStr = left;
  }

  const groups: number[] = [];
  for (const g of groupsStr) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(Number.parseInt(g, 16));
  }
  return groups;
}

/**
 * Returns true ONLY if the IP address is a globally routable public unicast IPv4 or IPv6 address.
 * Blocks loopback, private, link-local, CGNAT, multicast, reserved, documentation, and IPv4-mapped private ranges.
 */
export function isPublicIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().replace(/^\[|\]$/g, "");
  const version = net.isIP(ip);
  if (version === 4) {
    const u32 = parseIpv4ToUint32(ip);
    if (u32 === null) return false;
    return !BLOCKED_IPV4_CIDRS.some(([base, len]) => ipv4InCidr(u32, base, len));
  }
  if (version === 6) {
    const g = parseIpv6Groups(ip);
    if (!g || g.length !== 8) return false;

    // Check IPv4-mapped IPv6 (::ffff:0:0/96)
    if (
      g[0] === 0 &&
      g[1] === 0 &&
      g[2] === 0 &&
      g[3] === 0 &&
      g[4] === 0 &&
      g[5] === 0xffff
    ) {
      const u32 = (((g[6] << 16) | g[7]) >>> 0);
      return !BLOCKED_IPV4_CIDRS.some(([base, len]) => ipv4InCidr(u32, base, len));
    }

    // Must be within global unicast 2000::/3 (first group 0x2000..0x3fff)
    if ((g[0] & 0xe000) !== 0x2000) {
      return false;
    }

    // Exclude 2001::/23 (0x2001, second group < 0x0200)
    if (g[0] === 0x2001 && (g[1] & 0xfe00) === 0x0000) {
      return false;
    }
    // Exclude 2001:db8::/32 (documentation)
    if (g[0] === 0x2001 && g[1] === 0x0db8) {
      return false;
    }
    // Exclude 2002::/16 (6to4)
    if (g[0] === 0x2002) {
      return false;
    }
    // Exclude 3fff::/20 (documentation)
    if (g[0] === 0x3fff && (g[1] & 0xf000) === 0x0000) {
      return false;
    }

    return true;
  }
  return false;
}

/**
 * Validates and normalizes an MCP Events webhook callback URL.
 * Requires absolute HTTPS without credentials, fragments, or local/private host literals.
 */
export function validateCallbackUrl(rawUrl: unknown): URL {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new CallbackEndpointError(
      "invalid_url",
      "Callback URL must be a non-empty HTTPS URL."
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new CallbackEndpointError(
      "invalid_url",
      "Callback URL is not a valid absolute URL."
    );
  }

  if (parsed.protocol !== "https:") {
    throw new CallbackEndpointError(
      "invalid_url",
      `Callback URL must use https: protocol (received "${parsed.protocol}").`
    );
  }

  if (parsed.username || parsed.password) {
    throw new CallbackEndpointError(
      "invalid_url",
      "Callback URL must not contain embedded credentials."
    );
  }

  if (parsed.hash) {
    throw new CallbackEndpointError(
      "invalid_url",
      "Callback URL must not contain a fragment."
    );
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) {
    throw new CallbackEndpointError(
      "invalid_url",
      "Callback URL must contain a valid hostname."
    );
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new CallbackEndpointError(
      "ssrf_blocked",
      `Callback destination host "${host}" is not a public address.`
    );
  }

  const unbracketed = host.replace(/^\[|\]$/g, "");
  if (net.isIP(unbracketed) !== 0 && !isPublicIpAddress(unbracketed)) {
    throw new CallbackEndpointError(
      "ssrf_blocked",
      `Callback destination IP "${unbracketed}" is not a public address.`
    );
  }

  return parsed;
}

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

/**
 * Creates a production HTTPS transport that validates all resolved IPs at connection time,
 * pins the socket to a validated IP (preventing DNS rebinding), preserves TLS SNI hostname
 * verification, refuses redirects, enforces timeouts, and caps response body reads.
 */
export function createValidatedHttpsCallbackTransport(options?: {
  dnsLookup?: DnsLookupFn;
}): CallbackHttpTransport {
  const dnsLookup = options?.dnsLookup ?? defaultDnsLookup;

  return async (req: CallbackHttpRequest): Promise<CallbackHttpResponse> => {
    const parsedUrl = validateCallbackUrl(req.url);
    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, "");

    let resolved: Array<{ address: string; family: number }>;
    const ipVersion = net.isIP(hostname);
    if (ipVersion !== 0) {
      resolved = [{ address: hostname, family: ipVersion }];
    } else {
      try {
        resolved = await dnsLookup(hostname);
      } catch (err) {
        throw new CallbackEndpointError(
          "network_error",
          `DNS resolution failed for callback host "${hostname}": ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }

    if (resolved.length === 0) {
      throw new CallbackEndpointError(
        "network_error",
        `Callback hostname "${hostname}" resolved to no IP addresses.`
      );
    }

    for (const entry of resolved) {
      if (!isPublicIpAddress(entry.address)) {
        throw new CallbackEndpointError(
          "ssrf_blocked",
          `Callback hostname "${hostname}" resolved to non-public IP address.`
        );
      }
    }

    // Prefer IPv4 first when available (matches server dual-stack resilience)
    const selected =
      resolved.find((r) => r.family === 4) ?? resolved[0];

    return new Promise<CallbackHttpResponse>((resolve, reject) => {
      let settled = false;
      const done = (err: Error | null, res?: CallbackHttpResponse) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) reject(err);
        else resolve(res!);
      };

      const bodyBuf = Buffer.from(req.body, "utf8");
      const requestOptions: https.RequestOptions = {
        protocol: "https:",
        hostname,
        port: parsedUrl.port ? Number(parsedUrl.port) : 443,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: req.method,
        servername: net.isIP(hostname) === 0 ? hostname : undefined,
        rejectUnauthorized: true,
        headers: {
          ...req.headers,
          Host: parsedUrl.host,
          "Content-Length": String(bodyBuf.length),
        },
        lookup: (_host, lookupOpts, cb) => {
          if (lookupOpts && lookupOpts.all) {
            (
              cb as unknown as (
                err: NodeJS.ErrnoException | null,
                addresses: dns.LookupAddress[]
              ) => void
            )(null, [{ address: selected.address, family: selected.family }]);
            return;
          }
          cb(null, selected.address, selected.family);
        },
      };

      const clientReq = https.request(requestOptions, (res) => {
        const status = res.statusCode ?? 0;

        if (status >= 300 && status < 400) {
          res.resume();
          done(
            new CallbackEndpointError(
              "redirect_blocked",
              `Callback endpoint attempted an HTTP ${status} redirect, which is prohibited.`
            )
          );
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        res.on("data", (chunk: Buffer) => {
          if (truncated) return;
          if (total + chunk.length > MAX_RESPONSE_BODY_BYTES) {
            const remaining = MAX_RESPONSE_BODY_BYTES - total;
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining));
              total += remaining;
            }
            truncated = true;
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });

        res.on("end", () => {
          const normalizedHeaders: Record<string, string | undefined> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            normalizedHeaders[k.toLowerCase()] = Array.isArray(v)
              ? v.join(", ")
              : v;
          }
          done(null, {
            status,
            bodyText: Buffer.concat(chunks).toString("utf8"),
            headers: normalizedHeaders,
          });
        });

        res.on("error", (err) => {
          done(
            new CallbackEndpointError(
              "network_error",
              `Callback response stream failed: ${err.message}`
            )
          );
        });
      });

      const timer = setTimeout(() => {
        clientReq.destroy(
          new CallbackEndpointError(
            "timeout",
            `Callback request timed out after ${req.timeoutMs}ms.`
          )
        );
      }, req.timeoutMs);
      timer.unref?.();

      clientReq.on("error", (err) => {
        if (err instanceof CallbackEndpointError) {
          done(err);
        } else {
          done(
            new CallbackEndpointError(
              "network_error",
              `Callback request failed: ${err.message}`
            )
          );
        }
      });

      clientReq.write(bodyBuf);
      clientReq.end();
    });
  };
}

/**
 * Performs the OpenAI MCP Events challenge-response verification handshake against a callback URL.
 * Sends a signed POST containing `{ type: "verification", challenge }` and requires a 2xx JSON response
 * echoing the exact challenge string (compared in constant time).
 */
export async function verifyCallbackEndpoint(options: {
  url: string;
  secret: string;
  subscriptionId: string;
  transport: CallbackHttpTransport;
  timeoutMs?: number;
  nowMs?: number;
}): Promise<void> {
  const {
    url,
    secret,
    subscriptionId,
    transport,
    timeoutMs = 10_000,
    nowMs = Date.now(),
  } = options;

  // Validate URL syntax & SSRF policy before issuing any network call
  validateCallbackUrl(url);

  const challenge = crypto.randomBytes(24).toString("base64url");
  const webhookId = `msg_verification_${crypto.randomBytes(12).toString("hex")}`;
  const timestampSeconds = Math.floor(nowMs / 1000);
  const body = JSON.stringify({
    type: "verification",
    challenge,
  });

  const signature = signStandardWebhookPayload({
    webhookId,
    timestampSeconds,
    body,
    secrets: [secret],
  });

  let response: CallbackHttpResponse;
  try {
    response = await transport({
      url,
      method: "POST",
      timeoutMs,
      headers: {
        "Content-Type": "application/json",
        "webhook-id": webhookId,
        "webhook-timestamp": String(timestampSeconds),
        "webhook-signature": signature,
        "X-MCP-Subscription-Id": subscriptionId,
      },
      body,
    });
  } catch (err) {
    if (err instanceof CallbackEndpointError) throw err;
    throw new CallbackEndpointError(
      "network_error",
      `Callback verification request failed: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }

  if (response.status >= 300 && response.status < 400) {
    throw new CallbackEndpointError(
      "redirect_blocked",
      `Callback verification received prohibited HTTP ${response.status} redirect.`
    );
  }

  if (response.status < 200 || response.status >= 300) {
    throw new CallbackEndpointError(
      "http_error",
      `Callback verification endpoint returned HTTP ${response.status}.`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(response.bodyText);
  } catch {
    throw new CallbackEndpointError(
      "challenge_failed",
      "Callback verification response was not valid JSON."
    );
  }

  const echoed =
    parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>).challenge
      : undefined;

  if (typeof echoed !== "string" || !timingSafeEqualString(echoed, challenge)) {
    throw new CallbackEndpointError(
      "challenge_failed",
      "Callback verification response did not echo the expected challenge."
    );
  }
}
