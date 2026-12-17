import crypto from "node:crypto";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { ZendeskMcpConfig } from "../config.js";
import { SafeLogger } from "../logger.js";
import { ZendeskApiClient } from "../zendesk-client.js";
import {
  createValidatedHttpsCallbackTransport,
  validateCallbackUrl,
  verifyCallbackEndpoint,
} from "./callback-transport.js";
import {
  canonicalJsonStringify,
  deriveSubscriptionId,
  isSupportedEventName,
  matchesSubscriptionFilters,
  validateEventArguments,
  ZENDESK_EVENT_CATALOG,
} from "./catalog.js";
import {
  signStandardWebhookPayload,
  timingSafeEqualString,
  validateStandardWebhookSecret,
  verifyZendeskWebhookSignature,
} from "./signing.js";
import { PersistentEventsStore } from "./store.js";
import {
  CallbackEndpointError,
  CallbackHttpTransport,
  MAX_MCP_EVENT_PAYLOAD_BYTES,
  McpEventDefinition,
  McpEventEnvelope,
  PendingDeliveryRecord,
  SelfWriteRecord,
  StoredSubscription,
} from "./types.js";
import { ZendeskWebhookNormalizer } from "./zendesk-normalizer.js";

const SECRET_ROTATION_WINDOW_MS = 10 * 60 * 1000; // 10 minutes dual-signature window
const VERIFIED_CALLBACK_TTL_MS = 60 * 60 * 1000; // 1 hour callback verification cache
const DELIVERY_TIMEOUT_MS = 10_000;

export interface EventsAuthContext {
  principal: string;
}

export interface EventsListResult {
  events: readonly McpEventDefinition[];
  nextCursor?: string;
}

export interface EventsSubscribeResult {
  id: string;
  refreshBefore: string | null;
  cursor: null;
  truncated: false;
}

export interface ZendeskWebhookIngestResult {
  status: number;
  body: Record<string, unknown>;
}

export interface McpEventsServiceOptions {
  config: ZendeskMcpConfig;
  client?: Pick<ZendeskApiClient, "getUser">;
  logger: SafeLogger;
  store?: PersistentEventsStore;
  callbackTransport?: CallbackHttpTransport;
  /**
   * Optional authorization hook checked on events/list, events/subscribe, events/unsubscribe,
   * and prior to outbound webhook delivery (e.g. verifying Zendesk OAuth access has not been revoked).
   */
  verifyAccountAccess?: (principal: string) => Promise<boolean>;
  nowFn?: () => number;
}

function parseRetryAfterMs(headerVal: string | undefined, maxCapMs: number): number | null {
  if (!headerVal) return null;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number.parseInt(trimmed, 10) * 1000, maxCapMs);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.min(Math.max(0, dateMs - Date.now()), maxCapMs);
  }
  return null;
}

function isRetryableStatus(status: number): boolean {
  if (status === 410 || status === 413) return false;
  if (status === 408 || status === 429) return true;
  return status >= 500 && status <= 599;
}

export function deriveDefaultPrincipal(config: ZendeskMcpConfig): string {
  const tokenPart = config.httpBearerToken
    ? crypto
        .createHash("sha256")
        .update(config.httpBearerToken, "utf8")
        .digest("hex")
        .slice(0, 16)
    : "local";
  return `zendesk:${config.subdomain}:${tokenPart}`;
}

export class McpEventsService {
  private readonly config: ZendeskMcpConfig;
  private readonly logger: SafeLogger;
  public readonly store: PersistentEventsStore;
  public readonly normalizer: ZendeskWebhookNormalizer;
  private readonly callbackTransport: CallbackHttpTransport;
  private readonly verifyAccountAccess?: (principal: string) => Promise<boolean>;
  private readonly nowFn: () => number;

  private readonly pendingDeliveries = new Set<Promise<void>>();
  private readonly activeDeliveryIds = new Set<string>();
  private readonly activeSleeps = new Set<() => void>();
  private closed = false;

  constructor(options: McpEventsServiceOptions) {
    this.config = options.config;
    this.logger = options.logger;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.verifyAccountAccess = options.verifyAccountAccess;

    this.store =
      options.store ??
      new PersistentEventsStore({
        storageDir: options.config.eventsStorageDir,
        subdomain: options.config.subdomain,
        secretEncryptionKey: options.config.eventsSecretKey,
        selfWriteWindowMs: options.config.eventsSelfWriteWindowMs,
      });

    this.normalizer = new ZendeskWebhookNormalizer({
      subdomain: options.config.subdomain,
      store: this.store,
      client: options.client,
      logger: options.logger,
      configuredAgentUserId: options.config.eventsAgentUserId,
      ignoredActorIds: options.config.eventsIgnoredActorIds,
      ignoredTags: options.config.eventsIgnoredTags,
    });

    this.callbackTransport =
      options.callbackTransport ?? createValidatedHttpsCallbackTransport();
  }

  public async initialize(): Promise<void> {
    await this.store.load();
    await this.resumePendingDeliveries();
  }

  /**
   * Resumes any durably persisted pending deliveries that were interrupted by a server restart.
   */
  public async resumePendingDeliveries(): Promise<number> {
    if (this.closed) return 0;
    const pending = await this.store.listPendingDeliveries();
    let resumed = 0;
    for (const record of pending) {
      if (this.activeDeliveryIds.has(record.deliveryId)) continue;
      resumed++;
      this.spawnDeliveryTask(record);
    }
    if (resumed > 0) {
      this.logger.info("Resumed persisted pending MCP event deliveries", {
        count: resumed,
      });
    }
    return resumed;
  }

  public recordSelfWrite(record: SelfWriteRecord): void {
    this.store.recordSelfWrite(record);
    if (record.actorId) {
      this.normalizer.setSelfAgentUserId(record.actorId);
    }
  }

  public getKnownSecrets(): string[] {
    return [
      ...this.config.zendeskWebhookSigningSecrets,
      ...(this.config.zendeskWebhookBearerToken
        ? [this.config.zendeskWebhookBearerToken]
        : []),
      ...(this.config.eventsSecretKey ? [this.config.eventsSecretKey] : []),
      ...this.store.getKnownSigningSecrets(),
    ];
  }

  private async assertAuthorized(principal: string): Promise<void> {
    if (!this.verifyAccountAccess) return;
    const allowed = await this.verifyAccountAccess(principal);
    if (!allowed) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        "Connected Zendesk account is no longer authorized."
      );
    }
  }

  public async listEvents(
    rawParams: unknown,
    auth: EventsAuthContext
  ): Promise<EventsListResult> {
    await this.assertAuthorized(auth.principal);

    if (rawParams !== undefined && rawParams !== null) {
      if (typeof rawParams !== "object" || Array.isArray(rawParams)) {
        throw new McpError(
          ErrorCode.InvalidParams,
          "events/list params must be an object."
        );
      }
      const cursor = (rawParams as Record<string, unknown>).cursor;
      if (cursor !== undefined && cursor !== null) {
        if (typeof cursor !== "string" || cursor.trim() === "") {
          throw new McpError(ErrorCode.InvalidParams, "Invalid pagination cursor.");
        }
        // Catalog fits in a single page; reject unknown cursors cleanly
        throw new McpError(ErrorCode.InvalidParams, "Unknown pagination cursor.");
      }
    }

    return {
      events: ZENDESK_EVENT_CATALOG,
    };
  }

  public async subscribe(
    rawParams: unknown,
    auth: EventsAuthContext
  ): Promise<EventsSubscribeResult> {
    await this.assertAuthorized(auth.principal);

    if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        "events/subscribe requires a JSON object params payload."
      );
    }
    const params = rawParams as Record<string, unknown>;

    // 1. Validate event name
    if (!isSupportedEventName(params.name)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Unknown or unsupported event name "${String(params.name ?? "")}". Call events/list to discover supported events.`
      );
    }
    const eventName = params.name;

    // 2. Validate filter arguments against event inputSchema
    let normalizedArgs: Record<string, unknown>;
    try {
      normalizedArgs = validateEventArguments(eventName, params.arguments);
    } catch (err) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Invalid subscription arguments for "${eventName}": ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }

    // 3. Validate delivery configuration
    const delivery = params.delivery;
    if (!delivery || typeof delivery !== "object" || Array.isArray(delivery)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        "delivery object with mode, url, and secret is required."
      );
    }
    const deliveryObj = delivery as Record<string, unknown>;
    if (deliveryObj.mode !== "webhook") {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Unsupported delivery mode "${String(deliveryObj.mode ?? "")}". Only "webhook" delivery is supported.`
      );
    }

    // Validate signing secret (whsec_ + 24-64 decoded bytes)
    let validatedSecret: string;
    try {
      validatedSecret = validateStandardWebhookSecret(deliveryObj.secret).raw;
    } catch (err) {
      throw new McpError(
        ErrorCode.InvalidParams,
        err instanceof Error ? err.message : String(err)
      );
    }

    // Validate callback URL (must be HTTPS, public, no credentials/fragment)
    let normalizedUrl: string;
    try {
      normalizedUrl = validateCallbackUrl(deliveryObj.url).toString();
    } catch (err) {
      if (err instanceof CallbackEndpointError) {
        throw new McpError(err.code, err.message, err.data);
      }
      throw new McpError(
        ErrorCode.InvalidParams,
        err instanceof Error ? err.message : String(err)
      );
    }

    // 4. Validate ttlMs and compute refreshBefore
    const nowMs = this.nowFn();
    let refreshBefore: string | null;
    if (params.ttlMs === null) {
      refreshBefore = null;
    } else if (params.ttlMs === undefined) {
      refreshBefore = new Date(
        nowMs + this.config.eventsDefaultTtlMs
      ).toISOString();
    } else if (
      typeof params.ttlMs === "number" &&
      Number.isFinite(params.ttlMs) &&
      params.ttlMs > 0
    ) {
      // Grant no more than requested ttlMs, except when enforcing minTtlMs to prevent refresh storms
      const grantedMs = Math.max(
        this.config.eventsMinTtlMs,
        Math.min(Math.floor(params.ttlMs), this.config.eventsMaxTtlMs)
      );
      refreshBefore = new Date(nowMs + grantedMs).toISOString();
    } else {
      throw new McpError(
        ErrorCode.InvalidParams,
        "ttlMs must be a positive number of milliseconds, null, or omitted."
      );
    }

    // 5. Derive deterministic subscription ID
    const canonicalArguments = canonicalJsonStringify(normalizedArgs);
    const subscriptionId = deriveSubscriptionId({
      principal: auth.principal,
      callbackUrl: normalizedUrl,
      eventName,
      canonicalArguments,
    });

    // 6. Verify callback URL (cached by principal + callbackUrl for bounded period)
    const alreadyVerified = await this.store.isCallbackVerified(
      auth.principal,
      normalizedUrl,
      nowMs
    );
    if (!alreadyVerified) {
      try {
        await verifyCallbackEndpoint({
          url: normalizedUrl,
          secret: validatedSecret,
          subscriptionId,
          transport: this.callbackTransport,
          timeoutMs: DELIVERY_TIMEOUT_MS,
          nowMs,
        });
        await this.store.markCallbackVerified(
          auth.principal,
          normalizedUrl,
          VERIFIED_CALLBACK_TTL_MS,
          nowMs
        );
      } catch (err) {
        if (err instanceof CallbackEndpointError) {
          throw new McpError(err.code, err.message, err.data);
        }
        throw new McpError(
          -32015,
          err instanceof Error ? err.message : String(err),
          { reason: "network_error" }
        );
      }
    }

    // 7. Upsert idempotently, preserving previous secret during short rotation window if secret changed
    const existing = await this.store.getSubscription(subscriptionId);
    let previousSecret: string | undefined = existing?.delivery.previousSecret;
    let previousSecretExpiresAt: string | undefined =
      existing?.delivery.previousSecretExpiresAt;

    if (
      existing &&
      !timingSafeEqualString(existing.delivery.secret, validatedSecret)
    ) {
      previousSecret = existing.delivery.secret;
      previousSecretExpiresAt = new Date(
        nowMs + SECRET_ROTATION_WINDOW_MS
      ).toISOString();
    } else if (
      previousSecretExpiresAt &&
      Date.parse(previousSecretExpiresAt) <= nowMs
    ) {
      previousSecret = undefined;
      previousSecretExpiresAt = undefined;
    }

    const nowIso = new Date(nowMs).toISOString();
    const stored: StoredSubscription = {
      id: subscriptionId,
      principal: auth.principal,
      name: eventName,
      arguments: normalizedArgs,
      canonicalArguments,
      delivery: {
        mode: "webhook",
        url: normalizedUrl,
        secret: validatedSecret,
        ...(previousSecret ? { previousSecret } : {}),
        ...(previousSecretExpiresAt ? { previousSecretExpiresAt } : {}),
      },
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
      refreshBefore,
    };

    await this.store.upsertSubscription(stored);
    this.logger.info("MCP event subscription active", {
      subscription_id: subscriptionId,
      event: eventName,
      refresh_before: refreshBefore,
    });

    return {
      id: subscriptionId,
      refreshBefore,
      cursor: null,
      truncated: false,
    };
  }

  public async unsubscribe(
    rawParams: unknown,
    auth: EventsAuthContext
  ): Promise<Record<string, never>> {
    await this.assertAuthorized(auth.principal);

    if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        "events/unsubscribe requires a JSON object params payload."
      );
    }
    const params = rawParams as Record<string, unknown>;

    if (!isSupportedEventName(params.name)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Unknown event name "${String(params.name ?? "")}".`
      );
    }
    const eventName = params.name;

    let normalizedArgs: Record<string, unknown>;
    try {
      normalizedArgs = validateEventArguments(eventName, params.arguments);
    } catch (err) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Invalid unsubscribe arguments: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }

    const delivery = params.delivery;
    if (!delivery || typeof delivery !== "object" || Array.isArray(delivery)) {
      throw new McpError(
        ErrorCode.InvalidParams,
        "delivery object with mode and url is required."
      );
    }
    const deliveryObj = delivery as Record<string, unknown>;
    if (deliveryObj.mode !== "webhook") {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Unsupported delivery mode "${String(deliveryObj.mode ?? "")}".`
      );
    }

    let normalizedUrl: string;
    try {
      normalizedUrl = new URL(String(deliveryObj.url ?? "").trim()).toString();
    } catch {
      throw new McpError(ErrorCode.InvalidParams, "Invalid delivery.url.");
    }

    const canonicalArguments = canonicalJsonStringify(normalizedArgs);
    const subscriptionId = deriveSubscriptionId({
      principal: auth.principal,
      callbackUrl: normalizedUrl,
      eventName,
      canonicalArguments,
    });

    const existing = await this.store.getSubscription(subscriptionId);
    if (existing && existing.principal === auth.principal) {
      await this.store.deleteSubscription(subscriptionId);
      this.logger.info("MCP event subscription removed", {
        subscription_id: subscriptionId,
        event: eventName,
      });
    }

    // Always idempotent
    return {};
  }

  /**
   * Authenticates, validates, deduplicates, normalizes, and dispatches an incoming Zendesk webhook.
   */
  public async ingestZendeskWebhook(options: {
    rawBody: Buffer;
    headers: Record<string, string | string[] | undefined>;
  }): Promise<ZendeskWebhookIngestResult> {
    const getHeader = (name: string): string | undefined => {
      const val = options.headers[name.toLowerCase()];
      if (Array.isArray(val)) return val[0];
      return val;
    };

    const hasHmacSecrets = this.config.zendeskWebhookSigningSecrets.length > 0;
    const hasBearerToken = Boolean(this.config.zendeskWebhookBearerToken);

    // Fail closed if no Zendesk webhook authentication is configured
    if (!hasHmacSecrets && !hasBearerToken) {
      return {
        status: 503,
        body: {
          error:
            "Zendesk webhook receiver is disabled until ZENDESK_WEBHOOK_SIGNING_SECRET (or ZENDESK_WEBHOOK_BEARER_TOKEN) is configured.",
        },
      };
    }

    const nowMs = this.nowFn();

    if (hasHmacSecrets) {
      const verification = verifyZendeskWebhookSignature({
        rawBody: options.rawBody,
        signatureHeader: getHeader("x-zendesk-webhook-signature"),
        timestampHeader: getHeader("x-zendesk-webhook-signature-timestamp"),
        signingSecrets: this.config.zendeskWebhookSigningSecrets,
        maxSkewMs: this.config.zendeskWebhookMaxSkewMs,
        nowMs,
      });
      if (!verification.valid) {
        this.logger.warn("Rejected unauthenticated Zendesk webhook", {
          reason: verification.reason,
        });
        return {
          status: 401,
          body: {
            error: "Invalid Zendesk webhook signature.",
            reason: verification.reason,
          },
        };
      }
    }

    if (hasBearerToken) {
      const authHeader = getHeader("authorization");
      const match = authHeader ? /^Bearer\s+(.+)$/i.exec(authHeader.trim()) : null;
      if (
        !match ||
        !timingSafeEqualString(
          match[1].trim(),
          this.config.zendeskWebhookBearerToken!
        )
      ) {
        this.logger.warn("Rejected Zendesk webhook with invalid bearer token");
        return {
          status: 401,
          body: { error: "Invalid Zendesk webhook bearer token." },
        };
      }
    }

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(options.rawBody.toString("utf8"));
    } catch {
      return {
        status: 400,
        body: { error: "Invalid JSON webhook payload." },
      };
    }

    const invocationId = getHeader("x-zendesk-webhook-invocation-id");
    const normalized = await this.normalizer.normalize(parsedPayload, {
      invocationId,
      nowMs,
    });

    if (normalized.outcome === "ignored" || !normalized.event) {
      return {
        status: 202,
        body: {
          status: "ignored",
          reason: normalized.reason ?? "filtered",
        },
      };
    }

    // Deduplicate across retries and server restarts
    const isDuplicate = await this.store.checkAndRecordDedupKeys(
      normalized.dedupKeys ?? [normalized.event.dedupKey],
      nowMs
    );
    if (isDuplicate) {
      return {
        status: 202,
        body: {
          status: "duplicate",
          event: normalized.event.name,
        },
      };
    }

    const activeSubs = await this.store.listActiveSubscriptions(nowMs);
    const matchingSubs = activeSubs.filter(
      (sub) =>
        sub.name === normalized.event!.name &&
        matchesSubscriptionFilters(normalized.event!, sub.arguments)
    );

    if (matchingSubs.length === 0) {
      return {
        status: 202,
        body: {
          status: "no_matching_subscriptions",
          event: normalized.event.name,
          ticket_id: normalized.event.ticketId,
        },
      };
    }

    // Persist and schedule asynchronous signed deliveries with retries (survives restarts)
    for (const sub of matchingSubs) {
      const eventId = `evt_${crypto
        .createHash("sha256")
        .update(`${normalized.event.dedupKey}:${sub.id}`, "utf8")
        .digest("hex")
        .slice(0, 24)}`;

      const envelope: McpEventEnvelope = {
        eventId,
        name: normalized.event.name,
        timestamp: normalized.event.timestamp,
        data: normalized.event.data,
        cursor: null,
      };

      const record: PendingDeliveryRecord = {
        deliveryId: `${sub.id}:${eventId}`,
        subscriptionId: sub.id,
        envelope,
        attemptsCompleted: 0,
        nextAttemptAtMs: nowMs,
        createdAt: new Date(nowMs).toISOString(),
      };

      await this.store.upsertPendingDelivery(record);
      this.spawnDeliveryTask(record);
    }

    return {
      status: 202,
      body: {
        status: "accepted",
        event: normalized.event.name,
        ticket_id: normalized.event.ticketId,
        matched_subscriptions: matchingSubs.length,
      },
    };
  }

  private spawnDeliveryTask(record: PendingDeliveryRecord): void {
    if (this.closed || this.activeDeliveryIds.has(record.deliveryId)) return;
    this.activeDeliveryIds.add(record.deliveryId);
    const task = this.deliverWithRetries(record).finally(() => {
      this.activeDeliveryIds.delete(record.deliveryId);
      this.pendingDeliveries.delete(task);
    });
    this.pendingDeliveries.add(task);
  }

  private sleep(ms: number): Promise<void> {
    if (ms <= 0 || this.closed) return Promise.resolve();
    return new Promise<void>((resolve) => {
      const cancel = () => {
        clearTimeout(timer);
        this.activeSleeps.delete(cancel);
        resolve();
      };
      const timer = setTimeout(() => {
        this.activeSleeps.delete(cancel);
        resolve();
      }, ms);
      this.activeSleeps.add(cancel);
    });
  }

  private async deliverWithRetries(record: PendingDeliveryRecord): Promise<void> {
    const { deliveryId, subscriptionId, envelope } = record;
    const body = JSON.stringify(envelope);
    const byteLength = Buffer.byteLength(body, "utf8");
    if (byteLength > MAX_MCP_EVENT_PAYLOAD_BYTES) {
      this.logger.error("Refusing to deliver MCP event exceeding 256 KiB", {
        event_id: envelope.eventId,
        subscription_id: subscriptionId,
        bytes: byteLength,
      });
      await this.store.removePendingDelivery(deliveryId);
      return;
    }

    const maxAttempts = Math.max(1, this.config.eventsDeliveryMaxAttempts);
    const baseBackoffMs = Math.max(10, this.config.eventsDeliveryBaseBackoffMs);

    // If resumed after restart with a future nextAttemptAtMs, wait the remaining backoff
    const initialWaitMs = record.nextAttemptAtMs - this.nowFn();
    if (initialWaitMs > 0) {
      await this.sleep(initialWaitMs);
      if (this.closed) return;
    }

    for (let attempt = record.attemptsCompleted + 1; attempt <= maxAttempts; attempt++) {
      if (this.closed) return;

      // Re-fetch latest subscription state before each attempt (respects unsubscribe, secret rotation, expiration)
      const currentSub = await this.store.getSubscription(subscriptionId);
      if (!currentSub) {
        this.logger.debug("Skipping delivery for removed subscription", {
          subscription_id: subscriptionId,
          event_id: envelope.eventId,
        });
        await this.store.removePendingDelivery(deliveryId);
        return;
      }

      const nowMs = this.nowFn();
      if (
        currentSub.refreshBefore !== null &&
        Date.parse(currentSub.refreshBefore) <= nowMs
      ) {
        await this.store.deleteSubscription(currentSub.id);
        await this.store.removePendingDelivery(deliveryId);
        this.logger.info("Stopped delivery for expired subscription", {
          subscription_id: currentSub.id,
        });
        return;
      }

      if (this.verifyAccountAccess) {
        const stillAuthorized = await this.verifyAccountAccess(
          currentSub.principal
        ).catch(() => false);
        if (!stillAuthorized) {
          this.logger.warn(
            "Stopped delivery because connected account access is revoked",
            { subscription_id: currentSub.id }
          );
          await this.store.removePendingDelivery(deliveryId);
          return;
        }
      }

      const secrets: string[] = [currentSub.delivery.secret];
      if (
        currentSub.delivery.previousSecret &&
        currentSub.delivery.previousSecretExpiresAt &&
        Date.parse(currentSub.delivery.previousSecretExpiresAt) > nowMs
      ) {
        secrets.push(currentSub.delivery.previousSecret);
      }

      const timestampSeconds = Math.floor(nowMs / 1000);
      const signature = signStandardWebhookPayload({
        webhookId: envelope.eventId,
        timestampSeconds,
        body,
        secrets,
      });

      let retryDelayMs: number | null = null;

      try {
        const response = await this.callbackTransport({
          url: currentSub.delivery.url,
          method: "POST",
          timeoutMs: DELIVERY_TIMEOUT_MS,
          headers: {
            "Content-Type": "application/json",
            "webhook-id": envelope.eventId,
            "webhook-timestamp": String(timestampSeconds),
            "webhook-signature": signature,
            "X-MCP-Subscription-Id": currentSub.id,
          },
          body,
        });

        if (response.status >= 200 && response.status < 300) {
          await this.store.removePendingDelivery(deliveryId);
          this.logger.info("Delivered MCP event webhook", {
            event_id: envelope.eventId,
            event: envelope.name,
            subscription_id: currentSub.id,
            status: response.status,
            attempt,
          });
          return;
        }

        if (response.status === 410) {
          this.logger.warn(
            "Callback returned 410 Gone; removing subscription without retrying",
            {
              subscription_id: currentSub.id,
              event_id: envelope.eventId,
            }
          );
          await this.store.deleteSubscription(currentSub.id);
          await this.store.removePendingDelivery(deliveryId);
          return;
        }

        if (response.status === 413) {
          this.logger.error(
            "Callback returned 413 Payload Too Large; not retrying",
            {
              subscription_id: currentSub.id,
              event_id: envelope.eventId,
            }
          );
          await this.store.removePendingDelivery(deliveryId);
          return;
        }

        if (!isRetryableStatus(response.status)) {
          this.logger.warn(
            "Callback returned non-retryable HTTP status; dropping delivery",
            {
              subscription_id: currentSub.id,
              event_id: envelope.eventId,
              status: response.status,
            }
          );
          await this.store.removePendingDelivery(deliveryId);
          return;
        }

        const retryAfter = parseRetryAfterMs(
          response.headers["retry-after"],
          60_000
        );
        retryDelayMs =
          retryAfter ??
          Math.min(baseBackoffMs * Math.pow(2, attempt - 1), 60_000);

        this.logger.warn("Transient MCP event delivery failure; will retry", {
          subscription_id: currentSub.id,
          event_id: envelope.eventId,
          status: response.status,
          attempt,
          max_attempts: maxAttempts,
        });
      } catch (err) {
        if (
          err instanceof CallbackEndpointError &&
          (err.data.reason === "invalid_url" ||
            err.data.reason === "ssrf_blocked" ||
            err.data.reason === "redirect_blocked")
        ) {
          this.logger.error("Blocked unsafe MCP event callback delivery", {
            subscription_id: currentSub.id,
            event_id: envelope.eventId,
            reason: err.data.reason,
          });
          await this.store.removePendingDelivery(deliveryId);
          return;
        }

        retryDelayMs = Math.min(baseBackoffMs * Math.pow(2, attempt - 1), 60_000);
        this.logger.warn("Network/timeout error delivering MCP event; will retry", {
          subscription_id: currentSub.id,
          event_id: envelope.eventId,
          attempt,
          max_attempts: maxAttempts,
          error: err instanceof Error ? err.message : String(err),
        });
      }

      if (attempt < maxAttempts && retryDelayMs !== null) {
        const jitter = Math.floor(Math.random() * Math.max(1, retryDelayMs * 0.2));
        const totalDelayMs = retryDelayMs + jitter;
        // Persist updated retry checkpoint so a restart resumes cleanly without losing the event
        await this.store.upsertPendingDelivery({
          ...record,
          attemptsCompleted: attempt,
          nextAttemptAtMs: this.nowFn() + totalDelayMs,
        });
        if (this.closed) return;
        await this.sleep(totalDelayMs);
      }
    }

    if (!this.closed) {
      await this.store.removePendingDelivery(deliveryId);
      this.logger.error("Exhausted MCP event delivery retries", {
        event_id: envelope.eventId,
        event: envelope.name,
        subscription_id: subscriptionId,
        attempts: maxAttempts,
      });
    }
  }

  public async waitForPendingDeliveries(): Promise<void> {
    while (this.pendingDeliveries.size > 0) {
      await Promise.allSettled(Array.from(this.pendingDeliveries));
    }
  }

  public close(): void {
    this.closed = true;
    for (const cancel of Array.from(this.activeSleeps)) {
      cancel();
    }
    this.activeSleeps.clear();
  }
}
