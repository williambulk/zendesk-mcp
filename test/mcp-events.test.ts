import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { loadConfig } from "../src/config.js";
import {
  createValidatedHttpsCallbackTransport,
  isPublicIpAddress,
  validateCallbackUrl,
} from "../src/events/callback-transport.js";
import { McpEventsService } from "../src/events/service.js";
import {
  computeZendeskWebhookSignature,
  verifyStandardWebhookSignature,
} from "../src/events/signing.js";
import {
  CallbackHttpRequest,
  CallbackHttpResponse,
  CallbackHttpTransport,
  MCP_EVENTS_CALLBACK_ERROR_CODE,
} from "../src/events/types.js";
import { startStreamableHttpServer } from "../src/http-transport.js";
import { SafeLogger } from "../src/logger.js";
import { saveTokenSetAtomically, ZendeskOAuthManager } from "../src/oauth.js";
import { redactSecrets } from "../src/security.js";
import { ZendeskApiClient } from "../src/zendesk-client.js";

function makeWhsecSecret(byteLength = 32): string {
  return `whsec_${crypto.randomBytes(byteLength).toString("base64")}`;
}

async function postMcpJsonRpc(
  baseUrl: string,
  bearerToken: string,
  payload: Record<string, unknown>
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${bearerToken}`,
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  // StreamableHTTP may return SSE ("event: message\ndata: {...}\n\n") or plain JSON
  let jsonStr = text.trim();
  if (jsonStr.startsWith("event:") || jsonStr.includes("\ndata:")) {
    const dataLine = jsonStr
      .split(/\r?\n/)
      .find((line) => line.startsWith("data:"));
    assert.ok(dataLine, `Expected SSE data line in response: ${text}`);
    jsonStr = dataLine.slice("data:".length).trim();
  }
  return {
    status: res.status,
    json: JSON.parse(jsonStr) as Record<string, unknown>,
  };
}

async function postSignedZendeskWebhook(
  baseUrl: string,
  signingSecret: string,
  payload: Record<string, unknown>,
  options?: {
    timestampIso?: string;
    overrideSignature?: string;
    path?: string;
    extraHeaders?: Record<string, string>;
  }
): Promise<{ status: number; json: Record<string, unknown> }> {
  const rawBody = JSON.stringify(payload);
  const ts = options?.timestampIso ?? new Date().toISOString();
  const sig =
    options?.overrideSignature ??
    computeZendeskWebhookSignature(ts, rawBody, signingSecret);

  const res = await fetch(`${baseUrl}${options?.path ?? "/webhooks/zendesk"}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Zendesk-Webhook-Signature": sig,
      "X-Zendesk-Webhook-Signature-Timestamp": ts,
      ...(options?.extraHeaders ?? {}),
    },
    body: rawBody,
  });
  return {
    status: res.status,
    json: (await res.json()) as Record<string, unknown>,
  };
}

function createTestEnv() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zendesk-mcp-events-"));
  const tokenFilePath = path.join(tmpDir, "tokens.json");
  const eventsStorageDir = path.join(tmpDir, "events-acme");
  const mcpBearer = "mcp-events-test-bearer-token-123456";
  const zendeskWebhookSecret = "zd_webhook_signing_secret_super_private_987654";

  return {
    tmpDir,
    tokenFilePath,
    eventsStorageDir,
    mcpBearer,
    zendeskWebhookSecret,
    cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }),
  };
}

describe("OpenAI MCP Events — Protocol, Security, Zendesk Webhook Receiver & Delivery", () => {
  it("enforces SSRF protection on callback URLs, public IP validation, and DNS rebinding checks", async () => {
    // Public IPv4 & IPv6 allowed
    assert.equal(isPublicIpAddress("93.184.216.34"), true);
    assert.equal(isPublicIpAddress("1.1.1.1"), true);
    assert.equal(
      isPublicIpAddress("2606:2800:220:1:248:1893:25c8:1946"),
      true
    );

    // Non-public IPv4 & IPv6 blocked
    for (const badIp of [
      "127.0.0.1",
      "10.0.0.5",
      "172.16.0.1",
      "192.168.1.10",
      "169.254.169.254", // cloud metadata
      "100.64.0.1", // CGNAT / Tailscale
      "0.0.0.0",
      "224.0.0.1",
      "240.0.0.1",
      "::1",
      "fe80::1",
      "fc00::1",
      "fd12:3456:789a::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "2001:db8::1",
    ]) {
      assert.equal(isPublicIpAddress(badIp), false, `Expected ${badIp} to be blocked`);
    }

    // URL validation rejects HTTP, localhost, credentials, fragments, private IPs
    for (const badUrl of [
      "http://callbacks.example.com/hook",
      "https://localhost/hook",
      "https://internal.local/hook",
      "https://127.0.0.1/hook",
      "https://169.254.169.254/latest/meta-data",
      "https://user:pass@callbacks.example.com/hook",
      "https://callbacks.example.com/hook#frag",
    ]) {
      assert.throws(() => validateCallbackUrl(badUrl));
    }

    // DNS rebinding / private resolution blocked at connection time
    const transport = createValidatedHttpsCallbackTransport({
      dnsLookup: async () => [{ address: "127.0.0.1", family: 4 }],
    });
    await assert.rejects(
      () =>
        transport({
          url: "https://rebind.example.com/mcp-events",
          method: "POST",
          headers: {},
          body: "{}",
          timeoutMs: 2000,
        }),
      (err: unknown) => {
        const e = err as { code?: number; data?: { reason?: string } };
        return e.code === MCP_EVENTS_CALLBACK_ERROR_CODE && e.data?.reason === "ssrf_blocked";
      }
    );

    // Redaction covers whsec_ secrets
    const secret = makeWhsecSecret(32);
    const redacted = redactSecrets(`Failed sending with ${secret} and {"secret":"abc123"}`);
    assert.ok(!redacted.includes(secret));
    assert.ok(redacted.includes("whsec_[REDACTED]"));
    assert.ok(redacted.includes('"secret":"[REDACTED]"'));
  });

  it("advertises events capability on initialize, lists all 5 events, verifies callbacks, persists encrypted subscriptions across restarts, and unsubscribes idempotently", async () => {
    const env = createTestEnv();
    try {
      await saveTokenSetAtomically(env.tokenFilePath, {
        access_token: "zd_access_tok",
        token_type: "bearer",
        scope: "read",
        expires_at: Date.now() + 3600_000,
        obtained_at: Date.now(),
        subdomain: "acme",
        grant_type: "authorization_code",
      });

      const config = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_events",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read"],
        enableWrites: false,
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpBearerToken: env.mcpBearer,
        zendeskWebhookSigningSecrets: [env.zendeskWebhookSecret],
        eventsStorageDir: env.eventsStorageDir,
        logLevel: "silent",
      });

      const logger = new SafeLogger({ level: "silent" });
      const oauthManager = new ZendeskOAuthManager({ config, logger });
      const zdClient = new ZendeskApiClient({ config, oauthManager, logger });

      const verificationCalls: CallbackHttpRequest[] = [];
      let failNextVerification = false;

      const mockCallbackTransport: CallbackHttpTransport = async (req) => {
        const parsed = JSON.parse(req.body) as { type?: string; challenge?: string };
        if (parsed.type === "verification") {
          verificationCalls.push(req);
          if (failNextVerification) {
            failNextVerification = false;
            return {
              status: 200,
              bodyText: JSON.stringify({ challenge: "wrong-challenge" }),
              headers: {},
            };
          }
          return {
            status: 200,
            bodyText: JSON.stringify({ challenge: parsed.challenge }),
            headers: {},
          };
        }
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const eventsService = new McpEventsService({
        config,
        client: zdClient,
        logger,
        callbackTransport: mockCallbackTransport,
      });

      const httpServer = await startStreamableHttpServer({
        config,
        client: zdClient,
        logger,
        knownSecrets: () => oauthManager.getKnownSecrets(),
        eventsService,
      });

      const addr = httpServer.address();
      assert.ok(addr && typeof addr === "object");
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      try {
        // 1. Initialize advertises BOTH tools and events capabilities
        const initRes = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "chatgpt-dot-test", version: "1.0.0" },
          },
        });
        assert.equal(initRes.status, 200);
        const initResult = initRes.json.result as {
          capabilities: { tools?: unknown; events?: unknown };
        };
        assert.ok(initResult.capabilities.tools, "tools capability preserved");
        assert.deepEqual(initResult.capabilities.events, {}, "events capability advertised");

        // 2. Existing tools/list still works unchanged
        const toolsRes = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
          params: {},
        });
        const tools = (toolsRes.json.result as { tools: Array<{ name: string }> }).tools;
        assert.equal(tools.length, 8);

        // 3. events/list returns all 5 Zendesk ticket events
        const listRes = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 3,
          method: "events/list",
          params: {},
        });
        const events = (
          listRes.json.result as { events: Array<{ name: string; delivery: string[] }> }
        ).events;
        assert.deepEqual(
          events.map((e) => e.name),
          [
            "ticket.created",
            "ticket.client_replied",
            "ticket.reopened",
            "ticket.assignment_changed",
            "ticket.priority_changed",
          ]
        );
        for (const ev of events) {
          assert.deepEqual(ev.delivery, ["webhook"]);
        }

        // 4. Invalid signing secret (<24 bytes) rejected with -32602
        const badSecretRes = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 4,
          method: "events/subscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { priorities: ["high"] },
            delivery: {
              mode: "webhook",
              url: "https://callbacks.openai.example/mcp/cb1",
              secret: makeWhsecSecret(12),
            },
          },
        });
        assert.equal(
          (badSecretRes.json.error as { code: number }).code,
          -32602
        );

        // 5. Failed challenge verification returns -32015 with data.reason = "challenge_failed"
        failNextVerification = true;
        const secret1 = makeWhsecSecret(32);
        const failVerifyRes = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 5,
          method: "events/subscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { priorities: ["high"] },
            delivery: {
              mode: "webhook",
              url: "https://callbacks.openai.example/mcp/cb_fail",
              secret: secret1,
            },
          },
        });
        const verifyErr = failVerifyRes.json.error as {
          code: number;
          data?: { reason?: string };
        };
        assert.equal(verifyErr.code, -32015);
        assert.equal(verifyErr.data?.reason, "challenge_failed");

        // 6. Successful subscribe triggers signed verification handshake
        const callbackUrl = "https://callbacks.openai.example/mcp/bugsy_cb";
        const subRes1 = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 6,
          method: "events/subscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { group_ids: [10], priorities: ["urgent", "high"] },
            delivery: {
              mode: "webhook",
              url: callbackUrl,
              secret: secret1,
            },
            ttlMs: 3_600_000,
            cursor: null,
          },
        });
        const subResult1 = subRes1.json.result as {
          id: string;
          refreshBefore: string | null;
          cursor: null;
          truncated: boolean;
        };
        assert.match(subResult1.id, /^sub_[0-9a-f]{32}$/);
        assert.ok(subResult1.refreshBefore);
        assert.equal(subResult1.cursor, null);
        assert.equal(subResult1.truncated, false);

        // Verify the challenge request itself was properly Standard Webhooks signed
        const lastVerifyReq = verificationCalls.at(-1)!;
        assert.equal(lastVerifyReq.headers["X-MCP-Subscription-Id"], subResult1.id);
        assert.ok(
          verifyStandardWebhookSignature({
            webhookId: lastVerifyReq.headers["webhook-id"],
            timestampSeconds: lastVerifyReq.headers["webhook-timestamp"],
            signatureHeader: lastVerifyReq.headers["webhook-signature"],
            body: lastVerifyReq.body,
            secret: secret1,
          })
        );

        // 7. Re-subscribing with different argument key order is idempotent & reuses cached verification!
        const verifyCountBefore = verificationCalls.length;
        const subRes2 = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 7,
          method: "events/subscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { priorities: ["high", "urgent"], group_ids: [10] },
            delivery: {
              mode: "webhook",
              url: callbackUrl,
              secret: secret1,
            },
            ttlMs: null, // request non-expiring
          },
        });
        const subResult2 = subRes2.json.result as {
          id: string;
          refreshBefore: string | null;
        };
        assert.equal(subResult2.id, subResult1.id);
        assert.equal(subResult2.refreshBefore, null);
        assert.equal(
          verificationCalls.length,
          verifyCountBefore,
          "Cached callback verification should avoid repeat challenge"
        );

        // 8. Secrets are encrypted at rest with 0600 permissions inside 0700 directory
        const subFilePath = path.join(env.eventsStorageDir, "subscriptions.json");
        const rawDisk = fs.readFileSync(subFilePath, "utf8");
        assert.ok(
          !rawDisk.includes(secret1),
          "Plaintext whsec_ secret must NEVER appear in subscriptions.json"
        );
        const fileStat = fs.statSync(subFilePath);
        assert.equal(fileStat.mode & 0o777, 0o600);
        const dirStat = fs.statSync(env.eventsStorageDir);
        assert.equal(dirStat.mode & 0o777, 0o700);

        // 9. Restart simulation: brand-new McpEventsService reloads persisted subscription
        const restartedService = new McpEventsService({
          config,
          client: zdClient,
          logger,
          callbackTransport: mockCallbackTransport,
        });
        await restartedService.initialize();
        const reloaded = await restartedService.store.getSubscription(subResult1.id);
        assert.ok(reloaded, "Subscription must persist across restarts");
        assert.equal(reloaded.delivery.secret, secret1);
        assert.equal(reloaded.refreshBefore, null);
        restartedService.close();

        // 10. Unsubscribe removes subscription and is idempotent
        const unsub1 = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 8,
          method: "events/unsubscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { priorities: ["high", "urgent"], group_ids: [10] },
            delivery: { mode: "webhook", url: callbackUrl },
          },
        });
        assert.deepEqual(unsub1.json.result, {});
        assert.equal(
          await eventsService.store.getSubscription(subResult1.id),
          undefined
        );

        const unsub2 = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
          jsonrpc: "2.0",
          id: 9,
          method: "events/unsubscribe",
          params: {
            name: "ticket.client_replied",
            arguments: { priorities: ["high", "urgent"], group_ids: [10] },
            delivery: { mode: "webhook", url: callbackUrl },
          },
        });
        assert.deepEqual(unsub2.json.result, {});
      } finally {
        eventsService.close();
        await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      }
    } finally {
      env.cleanup();
    }
  });

  it("authenticates Zendesk webhooks, handles all 5 event types, filters server-side, excludes agent updates & feedback loops, and deduplicates across restarts", async () => {
    const env = createTestEnv();
    try {
      await saveTokenSetAtomically(env.tokenFilePath, {
        access_token: "zd_access_tok",
        token_type: "bearer",
        scope: "read tickets:write",
        expires_at: Date.now() + 3600_000,
        obtained_at: Date.now(),
        subdomain: "acme",
        grant_type: "authorization_code",
      });

      const SELF_AGENT_ID = 9001;
      const OTHER_AGENT_ID = 9002;
      const END_USER_ID = 5001;

      const config = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_events",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read", "tickets:write"],
        enableWrites: true,
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpBearerToken: env.mcpBearer,
        zendeskWebhookSigningSecrets: [env.zendeskWebhookSecret],
        eventsStorageDir: env.eventsStorageDir,
        eventsAgentUserId: SELF_AGENT_ID,
        eventsIgnoredTags: ["bugsy_ignore"],
        eventsDeliveryBaseBackoffMs: 10,
        logLevel: "silent",
      });

      const logger = new SafeLogger({ level: "silent" });
      const mockZdFetch: typeof fetch = async (input) => {
        const url = new URL(String(input));
        const users: Record<string, { id: number; name: string; role: string }> = {
          "/api/v2/users/me.json": { id: SELF_AGENT_ID, name: "Bugsy Agent", role: "agent" },
          [`/api/v2/users/${SELF_AGENT_ID}.json`]: { id: SELF_AGENT_ID, name: "Bugsy Agent", role: "agent" },
          [`/api/v2/users/${OTHER_AGENT_ID}.json`]: { id: OTHER_AGENT_ID, name: "Teammate", role: "agent" },
          [`/api/v2/users/${END_USER_ID}.json`]: { id: END_USER_ID, name: "Alice Client", role: "end-user" },
        };
        if (users[url.pathname]) {
          return new Response(
            JSON.stringify({ user: { ...users[url.pathname], active: true, verified: true } }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        throw new Error(`Unexpected Zendesk fetch: ${url.toString()}`);
      };

      const oauthManager = new ZendeskOAuthManager({ config, logger, fetchFn: mockZdFetch });
      const zdClient = new ZendeskApiClient({ config, oauthManager, logger, fetchFn: mockZdFetch });

      const delivered: Array<{
        subscriptionId: string;
        webhookId: string;
        timestamp: string;
        signature: string;
        envelope: Record<string, unknown>;
        bodyBytes: number;
      }> = [];

      const mockCallbackTransport: CallbackHttpTransport = async (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        if (parsed.type === "verification") {
          return {
            status: 200,
            bodyText: JSON.stringify({ challenge: parsed.challenge }),
            headers: {},
          };
        }
        delivered.push({
          subscriptionId: req.headers["X-MCP-Subscription-Id"],
          webhookId: req.headers["webhook-id"],
          timestamp: req.headers["webhook-timestamp"],
          signature: req.headers["webhook-signature"],
          envelope: parsed,
          bodyBytes: Buffer.byteLength(req.body, "utf8"),
        });
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const eventsService = new McpEventsService({
        config,
        client: zdClient,
        logger,
        callbackTransport: mockCallbackTransport,
      });

      const httpServer = await startStreamableHttpServer({
        config,
        client: zdClient,
        logger,
        knownSecrets: () => oauthManager.getKnownSecrets(),
        eventsService,
      });

      const addr = httpServer.address();
      assert.ok(addr && typeof addr === "object");
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      try {
        // Reject unauthenticated / tampered / stale Zendesk webhooks
        const missingSig = await fetch(`${baseUrl}/webhooks/zendesk`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "zen:event-type:ticket.created" }),
        });
        assert.equal(missingSig.status, 401);

        const badSig = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          { type: "zen:event-type:ticket.created" },
          { overrideSignature: "invalid-base64-sig" }
        );
        assert.equal(badSig.status, 401);

        const staleTs = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          { type: "zen:event-type:ticket.created" },
          { timestampIso: new Date(Date.now() - 20 * 60 * 1000).toISOString() }
        );
        assert.equal(staleTs.status, 401);
        assert.equal(staleTs.json.reason, "timestamp_out_of_window");

        // Method not allowed on GET
        const getWebhook = await fetch(`${baseUrl}/webhooks/zendesk`, { method: "GET" });
        assert.equal(getWebhook.status, 405);

        // Subscribe to all 5 event types with realistic Bugsy filters
        const cbUrl = "https://callbacks.openai.example/mcp/bugsy";
        const secret = makeWhsecSecret(32);

        const subscribeEvent = async (
          id: number,
          name: string,
          args: Record<string, unknown> = {}
        ) => {
          const r = await postMcpJsonRpc(baseUrl, env.mcpBearer, {
            jsonrpc: "2.0",
            id,
            method: "events/subscribe",
            params: {
              name,
              arguments: args,
              delivery: { mode: "webhook", url: cbUrl, secret },
            },
          });
          assert.ok(r.json.result, `Subscribe ${name} failed: ${JSON.stringify(r.json)}`);
          return (r.json.result as { id: string }).id;
        };

        const subCreated = await subscribeEvent(10, "ticket.created", {
          group_ids: [42],
          exclude_tags: ["spam"],
        });
        const subReplied = await subscribeEvent(11, "ticket.client_replied", {
          group_ids: [42],
        });
        const subReopened = await subscribeEvent(12, "ticket.reopened", {
          group_ids: [42],
        });
        const subAssigned = await subscribeEvent(13, "ticket.assignment_changed", {
          new_assignee_ids: [SELF_AGENT_ID],
        });
        const subPriority = await subscribeEvent(14, "ticket.priority_changed", {
          escalated_only: true,
        });

        // A. ticket.created (client created, matching group 42) -> DELIVERED
        const createdTime = new Date().toISOString();
        const createdRes = await postSignedZendeskWebhook(baseUrl, env.zendeskWebhookSecret, {
          id: "zd-evt-create-1",
          type: "zen:event-type:ticket.created",
          time: createdTime,
          subject: "zen:ticket:1001",
          detail: {
            id: "1001",
            subject: "Cannot log into dashboard",
            description: "When I click sign in, I get a 500 error.",
            status: "new",
            priority: "normal",
            requester_id: String(END_USER_ID),
            submitter_id: String(END_USER_ID),
            actor_id: String(END_USER_ID),
            group_id: "42",
            tags: ["login"],
            created_at: createdTime,
            updated_at: createdTime,
            via: { channel: "email" },
          },
          event: { meta: { sequence: { id: "seq-create-1", position: 1 } } },
        });
        assert.equal(createdRes.status, 202);
        assert.equal(createdRes.json.status, "accepted");

        // Paired initial ticket.comment_added with same sequence ID must be IGNORED (no duplicate client_replied!)
        const pairedCommentRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-create-comment-1",
            type: "zen:event-type:ticket.comment_added",
            time: createdTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "new",
              priority: "normal",
              requester_id: String(END_USER_ID),
              group_id: "42",
              created_at: createdTime,
              updated_at: createdTime,
            },
            event: {
              comment: {
                id: "55001",
                is_public: true,
                body: "When I click sign in, I get a 500 error.",
                author: { id: END_USER_ID, is_staff: false, name: "Alice Client" },
              },
              meta: { sequence: { id: "seq-create-1", position: 2 } },
            },
          }
        );
        assert.equal(pairedCommentRes.json.status, "ignored");
        assert.equal(pairedCommentRes.json.reason, "initial_ticket_creation_comment");

        // Agent-created ticket must be IGNORED
        const agentCreatedRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-agent-create-2",
            type: "zen:event-type:ticket.created",
            time: new Date().toISOString(),
            subject: "zen:ticket:1002",
            detail: {
              id: "1002",
              subject: "Agent opened ticket",
              status: "open",
              requester_id: String(END_USER_ID),
              submitter_id: String(OTHER_AGENT_ID),
              actor_id: String(OTHER_AGENT_ID),
              group_id: "42",
              tags: [],
            },
          }
        );
        assert.equal(agentCreatedRes.json.status, "ignored");
        assert.equal(agentCreatedRes.json.reason, "agent_generated_update");

        // Non-matching filter (wrong group 99) -> no_matching_subscriptions
        const wrongGroupRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-wrong-group",
            type: "zen:event-type:ticket.created",
            time: new Date().toISOString(),
            subject: "zen:ticket:1003",
            detail: {
              id: "1003",
              subject: "Billing ticket",
              status: "new",
              requester_id: String(END_USER_ID),
              submitter_id: String(END_USER_ID),
              actor_id: String(END_USER_ID),
              group_id: "99",
              tags: [],
            },
          }
        );
        assert.equal(wrongGroupRes.json.status, "no_matching_subscriptions");

        // B. ticket.client_replied — public client comment -> DELIVERED
        const replyTime = new Date(Date.now() + 60_000).toISOString();
        const clientReplyRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-reply-1",
            type: "zen:event-type:ticket.comment_added",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "normal",
              requester_id: String(END_USER_ID),
              group_id: "42",
              created_at: createdTime,
              updated_at: replyTime,
              tags: ["login"],
            },
            event: {
              comment: {
                id: "55002",
                is_public: true,
                html_body: "<p>Still broken after clearing cookies! " + "x".repeat(600) + "</p>",
                author: { id: END_USER_ID, is_staff: false, name: "Alice Client" },
              },
            },
          }
        );
        assert.equal(clientReplyRes.json.status, "accepted");

        // Internal note -> IGNORED
        const internalNoteRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-internal-1",
            type: "zen:event-type:ticket.comment_added",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: { id: "1001", group_id: "42", created_at: createdTime, updated_at: replyTime },
            event: {
              comment: {
                id: "55003",
                is_public: false,
                body: "Internal agent triage note",
                author: { id: OTHER_AGENT_ID, is_staff: true, name: "Teammate" },
              },
            },
          }
        );
        assert.equal(internalNoteRes.json.status, "ignored");
        assert.equal(internalNoteRes.json.reason, "internal_note");

        // Public agent reply -> IGNORED
        const agentReplyRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-agent-reply-1",
            type: "zen:event-type:ticket.comment_added",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: { id: "1001", group_id: "42", created_at: createdTime, updated_at: replyTime },
            event: {
              comment: {
                id: "55004",
                is_public: true,
                body: "Agent reply to customer",
                author: { id: OTHER_AGENT_ID, is_staff: true, name: "Teammate" },
              },
            },
          }
        );
        assert.equal(agentReplyRes.json.status, "ignored");
        assert.equal(agentReplyRes.json.reason, "agent_generated_update");

        // C. ticket.reopened — client reopens solved ticket -> DELIVERED; agent reopens -> IGNORED
        const reopenClientRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-reopen-client",
            type: "zen:event-type:ticket.status_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "normal",
              requester_id: String(END_USER_ID),
              actor_id: String(END_USER_ID),
              group_id: "42",
              tags: ["login"],
            },
            event: { previous: "solved", current: "open" },
          }
        );
        assert.equal(reopenClientRes.json.status, "accepted");

        const reopenAgentRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-reopen-agent",
            type: "zen:event-type:ticket.status_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              actor_id: String(OTHER_AGENT_ID),
              group_id: "42",
            },
            event: { previous: "solved", current: "open" },
          }
        );
        assert.equal(reopenAgentRes.json.status, "ignored");
        assert.equal(reopenAgentRes.json.reason, "agent_generated_update");

        // D. ticket.assignment_changed — teammate assigns ticket to Bugsy -> DELIVERED; Bugsy self-assigns -> IGNORED
        const assignRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-assign-1",
            type: "zen:event-type:ticket.agent_assignment_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "normal",
              assignee_id: String(SELF_AGENT_ID),
              group_id: "42",
              actor_id: String(OTHER_AGENT_ID),
              tags: ["login"],
            },
            event: { previous: null, current: SELF_AGENT_ID },
          }
        );
        assert.equal(assignRes.json.status, "accepted");

        const selfAssignRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-assign-self",
            type: "zen:event-type:ticket.agent_assignment_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              assignee_id: String(SELF_AGENT_ID),
              actor_id: String(SELF_AGENT_ID),
            },
            event: { previous: OTHER_AGENT_ID, current: SELF_AGENT_ID },
          }
        );
        assert.equal(selfAssignRes.json.status, "ignored");
        assert.equal(selfAssignRes.json.reason, "self_or_ignored_actor");

        // E. ticket.priority_changed — escalated normal -> urgent -> DELIVERED; de-escalated urgent -> low -> filtered out
        const prioEscRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-prio-1",
            type: "zen:event-type:ticket.priority_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "urgent",
              assignee_id: String(SELF_AGENT_ID),
              group_id: "42",
              actor_id: String(OTHER_AGENT_ID),
              tags: ["login"],
            },
            event: { previous: "normal", current: "urgent" },
          }
        );
        assert.equal(prioEscRes.json.status, "accepted");

        const prioDownRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-prio-2",
            type: "zen:event-type:ticket.priority_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "low",
              actor_id: String(OTHER_AGENT_ID),
            },
            event: { previous: "urgent", current: "low" },
          }
        );
        assert.equal(prioDownRes.json.status, "no_matching_subscriptions");

        // F. Feedback loop suppression via SelfActionTracker (e.g. Zendesk rule echoing after MCP write)
        eventsService.recordSelfWrite({
          ticketId: 2002,
          action: "update_fields",
          timestampMs: Date.now(),
          fieldsChanged: ["priority"],
        });
        const loopRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-loop-2002",
            type: "zen:event-type:ticket.priority_changed",
            time: new Date().toISOString(),
            subject: "zen:ticket:2002",
            detail: {
              id: "2002",
              subject: "Loop test",
              status: "open",
              priority: "urgent",
              actor_id: String(OTHER_AGENT_ID), // even if a Zendesk trigger ran under another actor!
            },
            event: { previous: "normal", current: "urgent" },
          }
        );
        assert.equal(loopRes.json.status, "ignored");
        assert.equal(loopRes.json.reason, "self_action_feedback_loop");

        // G. Ignored tag suppression
        const ignoredTagRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-ignored-tag",
            type: "zen:event-type:ticket.priority_changed",
            time: new Date().toISOString(),
            subject: "zen:ticket:3003",
            detail: {
              id: "3003",
              subject: "Tagged ignore",
              status: "open",
              priority: "urgent",
              tags: ["bugsy_ignore"],
              actor_id: String(OTHER_AGENT_ID),
            },
            event: { previous: "normal", current: "urgent" },
          }
        );
        assert.equal(ignoredTagRes.json.status, "ignored");
        assert.equal(ignoredTagRes.json.reason, "ignored_tag");

        // H. Duplicate Zendesk webhook retry -> deduplicated
        const dupRes = await postSignedZendeskWebhook(
          baseUrl,
          env.zendeskWebhookSecret,
          {
            id: "zd-evt-prio-1",
            type: "zen:event-type:ticket.priority_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: {
              id: "1001",
              subject: "Cannot log into dashboard",
              status: "open",
              priority: "urgent",
              actor_id: String(OTHER_AGENT_ID),
            },
            event: { previous: "normal", current: "urgent" },
          }
        );
        assert.equal(dupRes.json.status, "duplicate");

        await eventsService.waitForPendingDeliveries();

        // Confirm exactly 5 events were delivered (one per event type), signed, and minimal!
        assert.equal(delivered.length, 5);
        assert.deepEqual(
          delivered.map((d) => [d.subscriptionId, d.envelope.name]),
          [
            [subCreated, "ticket.created"],
            [subReplied, "ticket.client_replied"],
            [subReopened, "ticket.reopened"],
            [subAssigned, "ticket.assignment_changed"],
            [subPriority, "ticket.priority_changed"],
          ]
        );

        for (const item of delivered) {
          assert.equal(item.webhookId, item.envelope.eventId);
          assert.equal(item.envelope.cursor, null);
          assert.ok(
            item.bodyBytes < 1500,
            `Expected minimal payload (<1500 bytes), got ${item.bodyBytes}`
          );
          assert.ok(
            verifyStandardWebhookSignature({
              webhookId: item.webhookId,
              timestampSeconds: item.timestamp,
              signatureHeader: item.signature,
              body: JSON.stringify(item.envelope),
              secret,
            }),
            `Invalid Standard Webhooks signature on ${String(item.envelope.name)}`
          );
        }

        // Verify HTML was stripped and excerpt bounded on ticket.client_replied
        const replyData = delivered[1].envelope.data as { excerpt: string };
        assert.ok(!replyData.excerpt.includes("<p>"));
        assert.ok(replyData.excerpt.length <= 400);

        // I. Persistent dedup across server restart
        const restarted = new McpEventsService({
          config,
          client: zdClient,
          logger,
          callbackTransport: mockCallbackTransport,
        });
        await restarted.initialize();
        const rawDup = Buffer.from(
          JSON.stringify({
            id: "zd-evt-prio-1",
            type: "zen:event-type:ticket.priority_changed",
            time: replyTime,
            subject: "zen:ticket:1001",
            detail: { id: "1001", priority: "urgent", actor_id: String(OTHER_AGENT_ID) },
            event: { previous: "normal", current: "urgent" },
          }),
          "utf8"
        );
        const tsNow = new Date().toISOString();
        const dupAfterRestart = await restarted.ingestZendeskWebhook({
          rawBody: rawDup,
          headers: {
            "x-zendesk-webhook-signature": computeZendeskWebhookSignature(
              tsNow,
              rawDup,
              env.zendeskWebhookSecret
            ),
            "x-zendesk-webhook-signature-timestamp": tsNow,
          },
        });
        assert.equal(dupAfterRestart.body.status, "duplicate");
        restarted.close();
      } finally {
        eventsService.close();
        await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      }
    } finally {
      env.cleanup();
    }
  });

  it("retries transient failures preserving eventId, honors 410 auto-unsubscribe & 413 no-retry, dual-signs during secret rotation, and stops on revoked access", async () => {
    const env = createTestEnv();
    try {
      const config = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_retry",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read"],
        enableWrites: false,
        zendeskWebhookSigningSecrets: [env.zendeskWebhookSecret],
        eventsStorageDir: env.eventsStorageDir,
        eventsDeliveryMaxAttempts: 4,
        eventsDeliveryBaseBackoffMs: 15,
        logLevel: "silent",
      });
      const logger = new SafeLogger({ level: "silent" });

      let accountAllowed = true;
      let mode: "retry_then_ok" | "gone_410" | "too_large_413" | "ok" = "retry_then_ok";
      const attempts: CallbackHttpRequest[] = [];
      let currentNowMs = Date.now();

      const mockTransport: CallbackHttpTransport = async (req): Promise<CallbackHttpResponse> => {
        const parsed = JSON.parse(req.body) as { type?: string; challenge?: string };
        if (parsed.type === "verification") {
          return {
            status: 200,
            bodyText: JSON.stringify({ challenge: parsed.challenge }),
            headers: {},
          };
        }
        attempts.push(req);
        if (mode === "retry_then_ok") {
          // Advance simulated clock by 2s per attempt to confirm fresh signing timestamp
          currentNowMs += 2000;
          if (attempts.length < 3) {
            return { status: 503, bodyText: "unavailable", headers: {} };
          }
          return { status: 200, bodyText: "{}", headers: {} };
        }
        if (mode === "gone_410") {
          return { status: 410, bodyText: "gone", headers: {} };
        }
        if (mode === "too_large_413") {
          return { status: 413, bodyText: "payload too large", headers: {} };
        }
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const service = new McpEventsService({
        config,
        logger,
        callbackTransport: mockTransport,
        verifyAccountAccess: async () => accountAllowed,
        nowFn: () => currentNowMs,
      });

      const principal = "zendesk:acme:test";
      const cbUrl = "https://callbacks.openai.example/mcp/retry";
      const oldSecret = makeWhsecSecret(32);
      const newSecret = makeWhsecSecret(32);

      // Subscribe, then refresh with a rotated signing secret
      const sub1 = await service.subscribe(
        {
          name: "ticket.priority_changed",
          arguments: {},
          delivery: { mode: "webhook", url: cbUrl, secret: oldSecret },
        },
        { principal }
      );
      const sub2 = await service.subscribe(
        {
          name: "ticket.priority_changed",
          arguments: {},
          delivery: { mode: "webhook", url: cbUrl, secret: newSecret },
        },
        { principal }
      );
      assert.equal(sub1.id, sub2.id);

      const sendWebhook = async (id: string) => {
        currentNowMs += 5000;
        const rawBody = Buffer.from(
          JSON.stringify({
            id,
            type: "zen:event-type:ticket.priority_changed",
            time: new Date(currentNowMs).toISOString(),
            subject: "zen:ticket:7001",
            detail: { id: "7001", subject: "Retry test", status: "open", priority: "urgent" },
            event: { previous: "normal", current: "urgent" },
          }),
          "utf8"
        );
        const ts = new Date(currentNowMs).toISOString();
        const res = await service.ingestZendeskWebhook({
          rawBody,
          headers: {
            "x-zendesk-webhook-signature": computeZendeskWebhookSignature(
              ts,
              rawBody,
              env.zendeskWebhookSecret
            ),
            "x-zendesk-webhook-signature-timestamp": ts,
          },
        });
        assert.equal(res.status, 202);
        await service.waitForPendingDeliveries();
      };

      // 1. Retries 503 twice then succeeds on 3rd attempt, preserving eventId & dual-signing
      await sendWebhook("zd-retry-1");
      assert.equal(attempts.length, 3);
      assert.equal(attempts[0].headers["webhook-id"], attempts[1].headers["webhook-id"]);
      assert.equal(attempts[1].headers["webhook-id"], attempts[2].headers["webhook-id"]);
      assert.notEqual(
        attempts[0].headers["webhook-timestamp"],
        attempts[2].headers["webhook-timestamp"],
        "Each retry must sign with a fresh timestamp"
      );
      // Both old and new secrets verify during the rotation window!
      assert.ok(
        verifyStandardWebhookSignature({
          webhookId: attempts[2].headers["webhook-id"],
          timestampSeconds: attempts[2].headers["webhook-timestamp"],
          signatureHeader: attempts[2].headers["webhook-signature"],
          body: attempts[2].body,
          secret: newSecret,
        })
      );
      assert.ok(
        verifyStandardWebhookSignature({
          webhookId: attempts[2].headers["webhook-id"],
          timestampSeconds: attempts[2].headers["webhook-timestamp"],
          signatureHeader: attempts[2].headers["webhook-signature"],
          body: attempts[2].body,
          secret: oldSecret,
        })
      );

      // 2. 413 Payload Too Large does NOT retry and keeps subscription
      attempts.length = 0;
      mode = "too_large_413";
      await sendWebhook("zd-retry-413");
      assert.equal(attempts.length, 1);
      assert.ok(await service.store.getSubscription(sub1.id));

      // 3. Revoked account access stops delivery without calling callback
      attempts.length = 0;
      accountAllowed = false;
      mode = "ok";
      await sendWebhook("zd-revoked");
      assert.equal(attempts.length, 0);

      // 4. 410 Gone does NOT retry and removes subscription automatically
      accountAllowed = true;
      mode = "gone_410";
      await sendWebhook("zd-retry-410");
      assert.equal(attempts.length, 1);
      assert.equal(await service.store.getSubscription(sub1.id), undefined);

      service.close();
    } finally {
      env.cleanup();
    }
  });

  it("fails closed on /webhooks/zendesk without webhook auth, enforces separate credentials, and supports rotating Zendesk signing secrets + group assignment & pending reopen filters", async () => {
    const env = createTestEnv();
    try {
      // Config must reject reusing MCP_HTTP_BEARER_TOKEN as ZENDESK_WEBHOOK_BEARER_TOKEN
      assert.throws(() =>
        loadConfig({
          subdomain: "acme",
          oauthClientId: "zd_client_cfg",
          tokenFilePath: env.tokenFilePath,
          oauthScopes: ["read"],
          enableWrites: false,
          transport: "http",
          httpBearerToken: env.mcpBearer,
          zendeskWebhookBearerToken: env.mcpBearer,
          logLevel: "silent",
        })
      );

      // Server without any Zendesk webhook secret configured returns 503 fail-closed
      const unconfiguredConfig = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_cfg",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read"],
        enableWrites: false,
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpBearerToken: env.mcpBearer,
        zendeskWebhookSigningSecrets: [],
        zendeskWebhookBearerToken: "",
        eventsStorageDir: env.eventsStorageDir,
        logLevel: "silent",
      });
      const logger = new SafeLogger({ level: "silent" });
      const oauthManager = new ZendeskOAuthManager({ config: unconfiguredConfig, logger });
      const zdClient = new ZendeskApiClient({ config: unconfiguredConfig, oauthManager, logger });
      const httpServer = await startStreamableHttpServer({
        config: unconfiguredConfig,
        client: zdClient,
        logger,
        knownSecrets: () => [],
      });
      const addr = httpServer.address();
      assert.ok(addr && typeof addr === "object");
      const baseUrl = `http://127.0.0.1:${addr.port}`;
      try {
        const res = await fetch(`${baseUrl}/webhooks/zendesk`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "zen:event-type:ticket.created" }),
        });
        assert.equal(res.status, 503);
      } finally {
        await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      }

      // Rotating Zendesk signing secrets + group assignment + pending->open reopen filter
      const secretPrimary = "zd_secret_primary_v2";
      const secretSecondary = "zd_secret_secondary_v1";
      const rotatingConfig = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_rot",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read"],
        enableWrites: false,
        zendeskWebhookSigningSecrets: [secretPrimary, secretSecondary],
        zendeskWebhookBearerToken: "",
        eventsStorageDir: path.join(env.tmpDir, "events-rot"),
        eventsDeliveryBaseBackoffMs: 10,
        logLevel: "silent",
      });

      const deliveredNames: Array<{ name: unknown; data: Record<string, unknown> }> = [];
      const transport: CallbackHttpTransport = async (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        if (parsed.type === "verification") {
          return { status: 200, bodyText: JSON.stringify({ challenge: parsed.challenge }), headers: {} };
        }
        deliveredNames.push({
          name: parsed.name,
          data: parsed.data as Record<string, unknown>,
        });
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const service = new McpEventsService({
        config: rotatingConfig,
        logger,
        callbackTransport: transport,
      });

      const principal = "zendesk:acme:rot";
      const cbSecret = makeWhsecSecret(32);
      const cbUrl = "https://callbacks.openai.example/mcp/rot";

      await service.subscribe(
        {
          name: "ticket.assignment_changed",
          arguments: { assignment_scope: "group", new_group_ids: [77] },
          delivery: { mode: "webhook", url: cbUrl, secret: cbSecret },
        },
        { principal }
      );
      await service.subscribe(
        {
          name: "ticket.reopened",
          arguments: { from_statuses: ["pending", "solved"] },
          delivery: { mode: "webhook", url: cbUrl, secret: cbSecret },
        },
        { principal }
      );

      // Sign with SECONDARY (rotating) Zendesk secret -> accepted!
      const ts = new Date().toISOString();
      const groupBody = Buffer.from(
        JSON.stringify({
          id: "zd-group-1",
          type: "zen:event-type:ticket.group_assignment_changed",
          time: ts,
          subject: "zen:ticket:8801",
          detail: { id: "8801", subject: "Escalate to Tier 2", status: "open", group_id: "77" },
          event: { previous: 11, current: 77 },
        }),
        "utf8"
      );
      const groupRes = await service.ingestZendeskWebhook({
        rawBody: groupBody,
        headers: {
          "x-zendesk-webhook-signature": computeZendeskWebhookSignature(ts, groupBody, secretSecondary),
          "x-zendesk-webhook-signature-timestamp": ts,
        },
      });
      assert.equal(groupRes.status, 202);
      assert.equal(groupRes.body.status, "accepted");

      // Pending -> Open reopen matches from_statuses: ["pending", "solved"]
      const reopenBody = Buffer.from(
        JSON.stringify({
          id: "zd-reopen-pending-1",
          type: "zen:event-type:ticket.status_changed",
          time: ts,
          subject: "zen:ticket:8802",
          detail: { id: "8802", subject: "Waiting reply", status: "open", actor_is_staff: false },
          event: { previous: "pending", current: "open" },
        }),
        "utf8"
      );
      const reopenRes = await service.ingestZendeskWebhook({
        rawBody: reopenBody,
        headers: {
          "x-zendesk-webhook-signature": computeZendeskWebhookSignature(ts, reopenBody, secretPrimary),
          "x-zendesk-webhook-signature-timestamp": ts,
        },
      });
      assert.equal(reopenRes.status, 202);
      assert.equal(reopenRes.body.status, "accepted");

      await service.waitForPendingDeliveries();
      assert.equal(deliveredNames.length, 2);
      assert.equal(deliveredNames[0].name, "ticket.assignment_changed");
      assert.equal(deliveredNames[0].data.change_type, "group");
      assert.equal(deliveredNames[0].data.previous_group_id, 11);
      assert.equal(deliveredNames[0].data.current_group_id, 77);
      assert.equal(deliveredNames[1].name, "ticket.reopened");
      assert.equal(deliveredNames[1].data.previous_status, "pending");

      service.close();
    } finally {
      env.cleanup();
    }
  });

  it("never suppresses legitimate client replies or reopens arriving during a self-write window, labels & sanitizes untrusted client content, and recovers pending deliveries across server restarts", async () => {
    const env = createTestEnv();
    try {
      const SELF_AGENT_ID = 9001;
      const END_USER_ID = 5001;
      const logger = new SafeLogger({ level: "silent" });

      const config = loadConfig({
        subdomain: "acme",
        oauthClientId: "zd_client_durable",
        tokenFilePath: env.tokenFilePath,
        oauthScopes: ["read"],
        enableWrites: false,
        zendeskWebhookSigningSecrets: [env.zendeskWebhookSecret],
        zendeskWebhookBearerToken: "",
        eventsStorageDir: env.eventsStorageDir,
        eventsAgentUserId: SELF_AGENT_ID,
        eventsDeliveryMaxAttempts: 5,
        eventsDeliveryBaseBackoffMs: 200, // long enough to interrupt mid-backoff for restart test
        eventsSelfWriteWindowMs: 60_000,
        logLevel: "silent",
      });

      const principal = "zendesk:acme:durable";
      const cbUrl = "https://callbacks.openai.example/mcp/durable";
      const cbSecret = makeWhsecSecret(32);

      // --- Part A: Self-write window must NOT suppress legitimate client reply or client reopen ---
      const deliveredPayloads: Array<Record<string, unknown>> = [];
      const okTransport: CallbackHttpTransport = async (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        if (parsed.type === "verification") {
          return { status: 200, bodyText: JSON.stringify({ challenge: parsed.challenge }), headers: {} };
        }
        deliveredPayloads.push(parsed);
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const svcA = new McpEventsService({
        config,
        logger,
        callbackTransport: okTransport,
      });
      await svcA.initialize();

      await svcA.subscribe(
        {
          name: "ticket.client_replied",
          arguments: {},
          delivery: { mode: "webhook", url: cbUrl, secret: cbSecret },
        },
        { principal }
      );
      await svcA.subscribe(
        {
          name: "ticket.reopened",
          arguments: {},
          delivery: { mode: "webhook", url: cbUrl, secret: cbSecret },
        },
        { principal }
      );

      const t0 = Date.now();
      // Bugsy just replied and solved ticket #5555
      svcA.recordSelfWrite({
        ticketId: 5555,
        action: "reply",
        timestampMs: t0,
        updatedStamp: new Date(t0).toISOString(),
        actorId: SELF_AGENT_ID,
      });

      const sendSigned = async (svc: McpEventsService, payload: Record<string, unknown>) => {
        const rawBody = Buffer.from(JSON.stringify(payload), "utf8");
        const ts = new Date().toISOString();
        return svc.ingestZendeskWebhook({
          rawBody,
          headers: {
            "x-zendesk-webhook-signature": computeZendeskWebhookSignature(
              ts,
              rawBody,
              env.zendeskWebhookSecret
            ),
            "x-zendesk-webhook-signature-timestamp": ts,
          },
        });
      };

      // 1. Legitimate client reply 1 second later on the SAME ticket #5555 MUST be delivered!
      // Include bidi override and control characters to verify untrusted text sanitization.
      const clientReplyRes = await sendSigned(svcA, {
        id: "zd-client-after-self-write-1",
        type: "zen:event-type:ticket.comment_added",
        time: new Date(t0 + 1000).toISOString(),
        subject: "zen:ticket:5555",
        detail: {
          id: "5555",
          subject: "Help\u202e urgent\x07 issue",
          status: "open",
          requester_id: String(END_USER_ID),
          created_at: new Date(t0 - 600_000).toISOString(),
          updated_at: new Date(t0 + 1000).toISOString(),
          tags: ["vip\u202e"],
        },
        event: {
          comment: {
            id: "77701",
            is_public: true,
            body: "Actually\u202e it is still\x00 broken!",
            author: { id: END_USER_ID, is_staff: false, name: "Alice\u202e" },
          },
        },
      });
      assert.equal(clientReplyRes.status, 202);
      assert.equal(clientReplyRes.body.status, "accepted");

      // 2. Legitimate client reopen 1 second later on the SAME ticket #5555 MUST be delivered!
      const clientReopenRes = await sendSigned(svcA, {
        id: "zd-reopen-after-self-write-1",
        type: "zen:event-type:ticket.status_changed",
        time: new Date(t0 + 1000).toISOString(),
        subject: "zen:ticket:5555",
        detail: {
          id: "5555",
          subject: "Help urgent issue",
          status: "open",
          requester_id: String(END_USER_ID),
          actor_id: String(END_USER_ID),
          actor_is_staff: false,
          updated_at: new Date(t0 + 1000).toISOString(),
        },
        event: { previous: "solved", current: "open" },
      });
      assert.equal(clientReopenRes.status, 202);
      assert.equal(clientReopenRes.body.status, "accepted");

      // 3. Zendesk automation rule echo on #5555 within self-write window IS still suppressed!
      const ruleEchoRes = await sendSigned(svcA, {
        id: "zd-rule-echo-5555",
        type: "zen:event-type:ticket.status_changed",
        time: new Date(t0 + 500).toISOString(),
        subject: "zen:ticket:5555",
        detail: {
          id: "5555",
          subject: "Help urgent issue",
          status: "open",
          via: { channel: "rule" },
          updated_at: new Date(t0 + 500).toISOString(),
        },
        event: { previous: "solved", current: "open" },
      });
      assert.equal(ruleEchoRes.body.status, "ignored");
      assert.equal(ruleEchoRes.body.reason, "self_action_feedback_loop");

      await svcA.waitForPendingDeliveries();
      assert.equal(deliveredPayloads.length, 2);

      const replyData = deliveredPayloads[0].data as Record<string, unknown>;
      assert.equal(replyData.content_trust, "untrusted_external_data");
      assert.deepEqual(replyData.untrusted_fields, [
        "subject",
        "author_name",
        "excerpt",
        "tags",
      ]);
      assert.equal(replyData.subject, "Help urgent issue");
      assert.equal(replyData.author_name, "Alice");
      assert.equal(replyData.excerpt, "Actually it is still broken!");
      assert.deepEqual(replyData.tags, ["vip"]);
      svcA.close();

      // --- Part B: Pending event delivery survives a server restart mid-retry ---
      const restartAttempts: CallbackHttpRequest[] = [];
      let failWith503 = true;
      let firstAttemptDone!: () => void;
      const firstAttemptPromise = new Promise<void>((resolve) => {
        firstAttemptDone = resolve;
      });

      const restartTransport: CallbackHttpTransport = async (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        if (parsed.type === "verification") {
          return { status: 200, bodyText: JSON.stringify({ challenge: parsed.challenge }), headers: {} };
        }
        restartAttempts.push(req);
        if (failWith503) {
          firstAttemptDone();
          return { status: 503, bodyText: "temporary outage", headers: {} };
        }
        return { status: 200, bodyText: "{}", headers: {} };
      };

      const svcBeforeRestart = new McpEventsService({
        config,
        logger,
        callbackTransport: restartTransport,
      });
      await svcBeforeRestart.initialize();

      const restartEventRes = await sendSigned(svcBeforeRestart, {
        id: "zd-restart-durable-1",
        type: "zen:event-type:ticket.comment_added",
        time: new Date(t0 + 5000).toISOString(),
        subject: "zen:ticket:5556",
        detail: {
          id: "5556",
          subject: "Durable retry ticket",
          status: "open",
          requester_id: String(END_USER_ID),
          created_at: new Date(t0 - 600_000).toISOString(),
          updated_at: new Date(t0 + 5000).toISOString(),
        },
        event: {
          comment: {
            id: "77702",
            is_public: true,
            body: "Please do not lose this reply during restart.",
            author: { id: END_USER_ID, is_staff: false, name: "Alice" },
          },
        },
      });
      assert.equal(restartEventRes.status, 202);
      assert.equal(restartEventRes.body.status, "accepted");

      // Wait until attempt 1 returns 503 and enters backoff sleep, then simulate server restart!
      await firstAttemptPromise;
      await new Promise((r) => setTimeout(r, 30));
      svcBeforeRestart.close();
      await svcBeforeRestart.waitForPendingDeliveries();

      assert.equal(restartAttempts.length, 1);
      const pendingFile = path.join(env.eventsStorageDir, "pending-deliveries.json");
      assert.ok(fs.existsSync(pendingFile), "pending-deliveries.json must exist on disk");
      assert.equal(fs.statSync(pendingFile).mode & 0o777, 0o600);

      // Start fresh McpEventsService after restart with callback now healthy (200 OK)
      failWith503 = false;
      const svcAfterRestart = new McpEventsService({
        config: { ...config, eventsDeliveryBaseBackoffMs: 10 },
        logger,
        callbackTransport: restartTransport,
      });
      await svcAfterRestart.initialize();
      await svcAfterRestart.waitForPendingDeliveries();

      assert.equal(
        restartAttempts.length,
        2,
        "Restarted server must resume and complete persisted pending delivery"
      );
      assert.equal(
        restartAttempts[0].headers["webhook-id"],
        restartAttempts[1].headers["webhook-id"],
        "Resumed delivery must preserve the exact eventId"
      );
      assert.ok(
        verifyStandardWebhookSignature({
          webhookId: restartAttempts[1].headers["webhook-id"],
          timestampSeconds: restartAttempts[1].headers["webhook-timestamp"],
          signatureHeader: restartAttempts[1].headers["webhook-signature"],
          body: restartAttempts[1].body,
          secret: cbSecret,
        })
      );
      assert.equal((await svcAfterRestart.store.listPendingDeliveries()).length, 0);
      svcAfterRestart.close();
    } finally {
      env.cleanup();
    }
  });
});
