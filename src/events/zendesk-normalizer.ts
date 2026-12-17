import { SafeLogger } from "../logger.js";
import { stripHtmlToText } from "../security.js";
import { ZendeskApiClient } from "../zendesk-client.js";
import {
  normalizePriority,
  normalizeStatus,
  PRIORITY_RANK,
} from "./catalog.js";
import { PersistentEventsStore } from "./store.js";
import {
  NormalizedTicketEvent,
  ZendeskPriority,
  ZendeskStatus,
  ZendeskTicketEventName,
} from "./types.js";

const MAX_SUBJECT_CHARS = 240;
const MAX_CREATED_EXCERPT_CHARS = 300;
const MAX_REPLY_EXCERPT_CHARS = 400;
const MAX_AUTHOR_NAME_CHARS = 120;
const MAX_TAGS = 20;
const USER_ROLE_CACHE_TTL_MS = 15 * 60 * 1000;
const USER_ROLE_CACHE_MAX_ENTRIES = 2000;
const SELF_USER_CACHE_TTL_MS = 10 * 60 * 1000;

export interface NormalizationResult {
  outcome: "emit" | "ignored";
  reason?: string;
  event?: NormalizedTicketEvent;
  dedupKeys?: string[];
}

export interface ZendeskNormalizerOptions {
  subdomain: string;
  store: PersistentEventsStore;
  client?: Pick<ZendeskApiClient, "getUser">;
  logger: SafeLogger;
  configuredAgentUserId?: number;
  ignoredActorIds?: readonly number[];
  ignoredTags?: readonly string[];
}

interface CachedRole {
  role: string | null;
  expiresAt: number;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function parseOptionalPositiveInt(value: unknown): number | null {
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) {
    return value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^[1-9]\d*$/.test(trimmed)) {
      const parsed = Number(trimmed);
      if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
    }
  }
  return null;
}

function parseOptionalString(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

// Strips ASCII control characters and Unicode bidi/zero-width spoofing characters from untrusted client text
const UNSAFE_CONTROL_AND_BIDI_REGEX =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

function sanitizeUntrustedText(raw: string): string {
  return raw.replace(UNSAFE_CONTROL_AND_BIDI_REGEX, "");
}

function parseTags(value: unknown): string[] {
  if (Array.isArray(value)) {
    return Array.from(
      new Set(
        value
          .map((t) => sanitizeUntrustedText(String(t)).trim().toLowerCase())
          .filter((t) => t.length > 0)
      )
    ).slice(0, MAX_TAGS);
  }
  if (typeof value === "string" && value.trim()) {
    return Array.from(
      new Set(
        value
          .split(/[\s,]+/)
          .map((t) => sanitizeUntrustedText(t).trim().toLowerCase())
          .filter((t) => t.length > 0)
      )
    ).slice(0, MAX_TAGS);
  }
  return [];
}

function boundText(raw: string | null | undefined, maxChars: number): string {
  const clean = sanitizeUntrustedText(raw ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/\s+/g, " ")
    .trim();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

function normalizeIsoTimestamp(raw: unknown): string {
  if (typeof raw === "string" && raw.trim()) {
    const ms = Date.parse(raw);
    if (Number.isFinite(ms)) {
      return new Date(ms).toISOString();
    }
  }
  return new Date().toISOString();
}

function extractTicketId(
  envelope: Record<string, unknown>,
  detail: Record<string, unknown> | null
): number | null {
  const fromDetail = parseOptionalPositiveInt(detail?.id);
  if (fromDetail !== null) return fromDetail;

  const subjectUrn = parseOptionalString(envelope.subject);
  if (subjectUrn) {
    const match = /^zen:ticket:([1-9]\d*)$/i.exec(subjectUrn);
    if (match) return parseOptionalPositiveInt(match[1]);
  }

  return parseOptionalPositiveInt(envelope.ticket_id);
}

function extractSequenceId(eventObj: Record<string, unknown> | null): string | null {
  const meta = asRecord(eventObj?.meta);
  const seq = asRecord(meta?.sequence);
  return parseOptionalString(seq?.id);
}

function isStaffRole(role: string | null | undefined): boolean {
  if (!role) return false;
  const r = role.trim().toLowerCase();
  return r === "agent" || r === "admin";
}

function isEndUserRole(role: string | null | undefined): boolean {
  if (!role) return false;
  return role.trim().toLowerCase() === "end-user";
}

export class ZendeskWebhookNormalizer {
  private readonly subdomain: string;
  private readonly store: PersistentEventsStore;
  private readonly client?: Pick<ZendeskApiClient, "getUser">;
  private readonly logger: SafeLogger;
  private readonly configuredAgentUserId?: number;
  private readonly ignoredActorIds: Set<number>;
  private readonly ignoredTags: Set<string>;

  private cachedSelfUserId: { id: number | null; expiresAt: number } | null = null;
  private readonly userRoleCache = new Map<number, CachedRole>();

  constructor(options: ZendeskNormalizerOptions) {
    this.subdomain = options.subdomain;
    this.store = options.store;
    this.client = options.client;
    this.logger = options.logger;
    this.configuredAgentUserId = options.configuredAgentUserId;
    this.ignoredActorIds = new Set(options.ignoredActorIds ?? []);
    this.ignoredTags = new Set(
      (options.ignoredTags ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean)
    );
  }

  public setSelfAgentUserId(id: number): void {
    this.cachedSelfUserId = {
      id,
      expiresAt: Date.now() + SELF_USER_CACHE_TTL_MS,
    };
  }

  private async getSelfAgentUserId(nowMs: number): Promise<number | null> {
    if (this.configuredAgentUserId) {
      return this.configuredAgentUserId;
    }
    if (this.cachedSelfUserId && this.cachedSelfUserId.expiresAt > nowMs) {
      return this.cachedSelfUserId.id;
    }
    if (!this.client) {
      return null;
    }
    try {
      const me = await this.client.getUser("me");
      const id = typeof me.user?.id === "number" ? me.user.id : null;
      this.cachedSelfUserId = {
        id,
        expiresAt: nowMs + SELF_USER_CACHE_TTL_MS,
      };
      return id;
    } catch (err) {
      this.logger.debug("Could not resolve authenticated Zendesk user ID for loop prevention", {
        error: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  }

  private async resolveUserRole(userId: number, nowMs: number): Promise<string | null> {
    const cached = this.userRoleCache.get(userId);
    if (cached && cached.expiresAt > nowMs) {
      return cached.role;
    }
    if (!this.client) return null;

    try {
      const res = await this.client.getUser(userId);
      const role = typeof res.user?.role === "string" ? res.user.role.toLowerCase() : null;
      if (this.userRoleCache.size >= USER_ROLE_CACHE_MAX_ENTRIES) {
        const oldestKey = this.userRoleCache.keys().next().value;
        if (oldestKey !== undefined) this.userRoleCache.delete(oldestKey);
      }
      this.userRoleCache.set(userId, {
        role,
        expiresAt: nowMs + USER_ROLE_CACHE_TTL_MS,
      });
      return role;
    } catch (err) {
      this.logger.debug("Could not resolve Zendesk user role for actor", {
        user_id: userId,
        error: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  }

  private ticketUrl(ticketId: number): string {
    return `https://${this.subdomain}.zendesk.com/agent/tickets/${ticketId}`;
  }

  /**
   * Normalizes an authenticated Zendesk webhook JSON payload (either Zendesk Event Webhook
   * `zen:event-type:ticket.*` or normalized Trigger Webhook payload) into a minimal MCP event,
   * applying agent-update exclusions and automation feedback-loop suppression.
   */
  public async normalize(
    rawPayload: unknown,
    options?: { invocationId?: string; nowMs?: number }
  ): Promise<NormalizationResult> {
    const nowMs = options?.nowMs ?? Date.now();
    const envelope = asRecord(rawPayload);
    if (!envelope) {
      return { outcome: "ignored", reason: "invalid_payload" };
    }

    // Support both native Zendesk Event Webhooks (`type: "zen:event-type:ticket.*"`, `detail`, `event`)
    // and Trigger-based webhook payloads (`event_type`, `ticket`).
    const rawType =
      parseOptionalString(envelope.type) ??
      parseOptionalString(envelope.event_type);
    if (!rawType) {
      return { outcome: "ignored", reason: "missing_event_type" };
    }

    const detail = asRecord(envelope.detail) ?? asRecord(envelope.ticket) ?? envelope;
    const eventObj = asRecord(envelope.event) ?? envelope;

    const ticketId = extractTicketId(envelope, detail);
    if (ticketId === null) {
      return { outcome: "ignored", reason: "missing_ticket_id" };
    }

    const webhookEventId =
      parseOptionalString(envelope.id) ?? options?.invocationId ?? null;
    const timestamp = normalizeIsoTimestamp(
      envelope.time ?? detail.updated_at ?? detail.created_at
    );
    const subject = boundText(
      parseOptionalString(detail.subject) ?? `(Ticket #${ticketId})`,
      MAX_SUBJECT_CHARS
    );
    const status = normalizeStatus(detail.status);
    const priority = normalizePriority(detail.priority);
    const requesterId = parseOptionalPositiveInt(detail.requester_id);
    const submitterId = parseOptionalPositiveInt(detail.submitter_id);
    const assigneeId = parseOptionalPositiveInt(detail.assignee_id);
    const groupId = parseOptionalPositiveInt(detail.group_id);
    const organizationId = parseOptionalPositiveInt(detail.organization_id);
    const brandId = parseOptionalPositiveInt(detail.brand_id);
    const actorId = parseOptionalPositiveInt(
      detail.actor_id ?? eventObj.actor_id ?? envelope.actor_id
    );
    const via = asRecord(detail.via);
    const channel = parseOptionalString(via?.channel ?? detail.channel);
    const tags = parseTags(detail.tags);
    const sequenceId = extractSequenceId(eventObj);

    // 1. Check ignored automation tags
    if (this.ignoredTags.size > 0 && tags.some((t) => this.ignoredTags.has(t))) {
      return { outcome: "ignored", reason: "ignored_tag" };
    }

    // 2. Check self-agent / ignored actor IDs
    const selfAgentId = await this.getSelfAgentUserId(nowMs);
    const commentObj = asRecord(eventObj.comment) ?? asRecord(envelope.comment);
    const commentAuthor = asRecord(commentObj?.author);
    const commentAuthorId = parseOptionalPositiveInt(
      commentAuthor?.id ?? commentObj?.author_id
    );
    const effectiveActorId = commentAuthorId ?? actorId;

    if (
      effectiveActorId !== null &&
      ((selfAgentId !== null && effectiveActorId === selfAgentId) ||
        this.ignoredActorIds.has(effectiveActorId))
    ) {
      return { outcome: "ignored", reason: "self_or_ignored_actor" };
    }

    const commentIdRaw = parseOptionalString(commentObj?.id);
    const updatedAtRaw = parseOptionalString(detail.updated_at);

    // 3. Route by Zendesk event type (evaluating self-write loop checks per event so
    //    verified end-user replies and reopens are NEVER suppressed by a self-write window)
    const normalizedType = rawType.toLowerCase();

    if (
      normalizedType === "zen:event-type:ticket.created" ||
      normalizedType === "ticket.created"
    ) {
      this.store.recordTicketCreationSequence(ticketId, sequenceId, nowMs);

      // Exclude agent-created tickets:
      // - Explicit actor_is_staff flag if provided
      // - Submitter differs from requester (agent opened ticket on behalf of client)
      // - Resolved actor/submitter role is agent/admin
      const explicitStaff =
        detail.actor_is_staff === true ||
        envelope.actor_is_staff === true ||
        detail.submitter_is_staff === true;
      if (explicitStaff) {
        return { outcome: "ignored", reason: "agent_generated_update" };
      }

      if (
        submitterId !== null &&
        requesterId !== null &&
        submitterId !== requesterId
      ) {
        return { outcome: "ignored", reason: "agent_generated_update" };
      }

      const creatorId = actorId ?? submitterId;
      if (creatorId !== null) {
        if (
          (selfAgentId !== null && creatorId === selfAgentId) ||
          this.ignoredActorIds.has(creatorId)
        ) {
          return { outcome: "ignored", reason: "self_or_ignored_actor" };
        }
        const role = await this.resolveUserRole(creatorId, nowMs);
        if (isStaffRole(role)) {
          return { outcome: "ignored", reason: "agent_generated_update" };
        }
      }

      const rawDesc =
        parseOptionalString(detail.description) ??
        parseOptionalString(commentObj?.body) ??
        (parseOptionalString(commentObj?.html_body)
          ? stripHtmlToText(parseOptionalString(commentObj?.html_body)!)
          : null);
      const excerpt = rawDesc ? boundText(rawDesc, MAX_CREATED_EXCERPT_CHARS) : null;
      const createdAt = normalizeIsoTimestamp(detail.created_at ?? timestamp);

      const semanticKey = `ticket.created:${ticketId}`;
      const dedupKeys = webhookEventId
        ? [`zd:${webhookEventId}`, semanticKey]
        : [semanticKey];

      return {
        outcome: "emit",
        dedupKeys,
        event: {
          dedupKey: webhookEventId ? `zd:${webhookEventId}` : semanticKey,
          name: "ticket.created",
          timestamp: createdAt,
          ticketId,
          metadata: {
            ticketId,
            groupId,
            assigneeId,
            requesterId,
            organizationId,
            brandId,
            priority,
            status: status ?? "new",
            tags,
            channel,
          },
          data: {
            ticket_id: ticketId,
            subject,
            status: status ?? "new",
            priority,
            requester_id: requesterId,
            assignee_id: assigneeId,
            group_id: groupId,
            organization_id: organizationId,
            tags,
            channel,
            excerpt,
            ticket_url: this.ticketUrl(ticketId),
            created_at: createdAt,
            content_trust: "untrusted_external_data",
            untrusted_fields: ["subject", "excerpt", "tags"],
          },
        },
      };
    }

    if (
      normalizedType === "zen:event-type:ticket.comment_added" ||
      normalizedType === "ticket.comment_added" ||
      normalizedType === "ticket.client_replied"
    ) {
      if (!commentObj) {
        return { outcome: "ignored", reason: "missing_comment_object" };
      }

      // Only public comments qualify as client replies
      const isPublic =
        commentObj.is_public === true || commentObj.public === true;
      if (!isPublic) {
        return { outcome: "ignored", reason: "internal_note" };
      }

      // Exclude agent/staff comments
      if (commentAuthor?.is_staff === true || commentObj.author_is_staff === true) {
        return { outcome: "ignored", reason: "agent_generated_update" };
      }

      const explicitlyNonStaff =
        commentAuthor?.is_staff === false || commentObj.author_is_staff === false;

      if (!explicitlyNonStaff) {
        if (commentAuthorId !== null) {
          const role = await this.resolveUserRole(commentAuthorId, nowMs);
          if (isStaffRole(role)) {
            return { outcome: "ignored", reason: "agent_generated_update" };
          }
          // If role could not be determined, fall back to checking requester_id match
          if (role === null && requesterId !== null && commentAuthorId !== requesterId) {
            return { outcome: "ignored", reason: "unverified_non_requester_author" };
          }
          if (role !== null && !isEndUserRole(role)) {
            return { outcome: "ignored", reason: "agent_generated_update" };
          }
        } else {
          return { outcome: "ignored", reason: "unknown_comment_author" };
        }
      }

      // Only check self-write for explicit matching commentId — verified end-user replies
      // arriving during a self-write window are NEVER suppressed!
      if (
        this.store.matchesRecentSelfWrite({
          ticketId,
          eventType: "ticket.client_replied",
          commentId: commentIdRaw,
          actorId: commentAuthorId,
          isVerifiedEndUser: true,
          viaChannel: channel,
          updatedAt: updatedAtRaw,
          nowMs,
        })
      ) {
        return { outcome: "ignored", reason: "self_action_feedback_loop" };
      }

      // Prevent duplicate firing when Zendesk emits comment_added alongside ticket.created
      if (
        this.store.isInitialCreationComment({
          ticketId,
          sequenceId,
          createdAt: parseOptionalString(detail.created_at),
          updatedAt: updatedAtRaw,
          nowMs,
        })
      ) {
        return { outcome: "ignored", reason: "initial_ticket_creation_comment" };
      }

      const rawBody =
        parseOptionalString(commentObj.body) ??
        parseOptionalString(commentObj.plain_body) ??
        (parseOptionalString(commentObj.html_body)
          ? stripHtmlToText(parseOptionalString(commentObj.html_body)!)
          : "");
      const excerpt = boundText(rawBody, MAX_REPLY_EXCERPT_CHARS);
      const commentId = commentIdRaw ?? `${ticketId}:${timestamp}`;
      const authorName = commentAuthor?.name
        ? boundText(String(commentAuthor.name), MAX_AUTHOR_NAME_CHARS)
        : null;

      const semanticKey = `ticket.client_replied:${ticketId}:${commentId}`;
      const dedupKeys = webhookEventId
        ? [`zd:${webhookEventId}`, semanticKey]
        : [semanticKey];

      return {
        outcome: "emit",
        dedupKeys,
        event: {
          dedupKey: webhookEventId ? `zd:${webhookEventId}` : semanticKey,
          name: "ticket.client_replied",
          timestamp,
          ticketId,
          metadata: {
            ticketId,
            groupId,
            assigneeId,
            requesterId,
            organizationId,
            brandId,
            priority,
            status: status ?? "open",
            tags,
            channel,
          },
          data: {
            ticket_id: ticketId,
            comment_id: commentId,
            subject,
            status: status ?? "open",
            priority,
            assignee_id: assigneeId,
            group_id: groupId,
            author_id: commentAuthorId,
            author_name: authorName,
            excerpt,
            tags,
            ticket_url: this.ticketUrl(ticketId),
            replied_at: timestamp,
            content_trust: "untrusted_external_data",
            untrusted_fields: ["subject", "author_name", "excerpt", "tags"],
          },
        },
      };
    }

    if (
      normalizedType === "zen:event-type:ticket.status_changed" ||
      normalizedType === "ticket.status_changed" ||
      normalizedType === "ticket.reopened"
    ) {
      const previousStatus = normalizeStatus(
        eventObj.previous ?? envelope.previous_status
      );
      const currentStatus =
        normalizeStatus(eventObj.current ?? envelope.current_status) ?? status;

      const validReopenFrom: readonly ZendeskStatus[] = [
        "solved",
        "closed",
        "pending",
        "hold",
      ];
      if (
        currentStatus !== "open" ||
        !previousStatus ||
        !validReopenFrom.includes(previousStatus)
      ) {
        return { outcome: "ignored", reason: "not_a_reopen_transition" };
      }

      // Exclude agent-generated reopens
      if (detail.actor_is_staff === true || envelope.actor_is_staff === true) {
        return { outcome: "ignored", reason: "agent_generated_update" };
      }
      let isVerifiedEndUser =
        detail.actor_is_staff === false || envelope.actor_is_staff === false;
      if (!isVerifiedEndUser && actorId !== null) {
        const role = await this.resolveUserRole(actorId, nowMs);
        if (isStaffRole(role)) {
          return { outcome: "ignored", reason: "agent_generated_update" };
        }
        if (isEndUserRole(role)) {
          isVerifiedEndUser = true;
        }
      }

      if (
        this.store.matchesRecentSelfWrite({
          ticketId,
          eventType: "ticket.reopened",
          actorId,
          isVerifiedEndUser,
          viaChannel: channel,
          updatedAt: updatedAtRaw,
          changedFields: ["status"],
          nowMs,
        })
      ) {
        return { outcome: "ignored", reason: "self_action_feedback_loop" };
      }

      const semanticKey = `ticket.reopened:${ticketId}:${previousStatus}->${currentStatus}:${
        sequenceId ?? timestamp
      }`;
      const dedupKeys = webhookEventId
        ? [`zd:${webhookEventId}`, semanticKey]
        : [semanticKey];

      return {
        outcome: "emit",
        dedupKeys,
        event: {
          dedupKey: webhookEventId ? `zd:${webhookEventId}` : semanticKey,
          name: "ticket.reopened",
          timestamp,
          ticketId,
          metadata: {
            ticketId,
            groupId,
            assigneeId,
            requesterId,
            organizationId,
            brandId,
            priority,
            status: currentStatus,
            previousStatus,
            tags,
            channel,
          },
          data: {
            ticket_id: ticketId,
            subject,
            previous_status: previousStatus,
            current_status: currentStatus,
            priority,
            assignee_id: assigneeId,
            group_id: groupId,
            requester_id: requesterId,
            actor_id: actorId,
            tags,
            ticket_url: this.ticketUrl(ticketId),
            changed_at: timestamp,
            content_trust: "untrusted_external_data",
            untrusted_fields: ["subject", "tags"],
          },
        },
      };
    }

    if (
      normalizedType === "zen:event-type:ticket.agent_assignment_changed" ||
      normalizedType === "zen:event-type:ticket.group_assignment_changed" ||
      normalizedType === "ticket.assignment_changed"
    ) {
      const isGroupChange =
        normalizedType === "zen:event-type:ticket.group_assignment_changed" ||
        parseOptionalString(eventObj.change_type)?.toLowerCase() === "group";

      let previousAssigneeId: number | null = assigneeId;
      let currentAssigneeId: number | null = assigneeId;
      let previousGroupId: number | null = groupId;
      let currentGroupId: number | null = groupId;

      if (isGroupChange) {
        previousGroupId = parseOptionalPositiveInt(
          eventObj.previous ?? envelope.previous_group_id
        );
        currentGroupId =
          parseOptionalPositiveInt(
            eventObj.current ?? envelope.current_group_id
          ) ?? groupId;
        if (previousGroupId === currentGroupId) {
          return { outcome: "ignored", reason: "noop_assignment_change" };
        }
      } else {
        previousAssigneeId = parseOptionalPositiveInt(
          eventObj.previous ?? envelope.previous_assignee_id
        );
        currentAssigneeId =
          parseOptionalPositiveInt(
            eventObj.current ?? envelope.current_assignee_id
          ) ?? (eventObj.current === null ? null : assigneeId);
        if (previousAssigneeId === currentAssigneeId) {
          return { outcome: "ignored", reason: "noop_assignment_change" };
        }
      }

      const changeType: "agent" | "group" = isGroupChange ? "group" : "agent";
      if (
        this.store.matchesRecentSelfWrite({
          ticketId,
          eventType: "ticket.assignment_changed",
          actorId,
          isVerifiedEndUser: false,
          viaChannel: channel,
          updatedAt: updatedAtRaw,
          changedFields: isGroupChange ? ["group_id"] : ["assignee_id"],
          nowMs,
        })
      ) {
        return { outcome: "ignored", reason: "self_action_feedback_loop" };
      }

      const transitionKey = isGroupChange
        ? `group:${previousGroupId ?? "none"}->${currentGroupId ?? "none"}`
        : `agent:${previousAssigneeId ?? "none"}->${currentAssigneeId ?? "none"}`;
      const semanticKey = `ticket.assignment_changed:${ticketId}:${transitionKey}:${
        sequenceId ?? timestamp
      }`;
      const dedupKeys = webhookEventId
        ? [`zd:${webhookEventId}`, semanticKey]
        : [semanticKey];

      return {
        outcome: "emit",
        dedupKeys,
        event: {
          dedupKey: webhookEventId ? `zd:${webhookEventId}` : semanticKey,
          name: "ticket.assignment_changed",
          timestamp,
          ticketId,
          metadata: {
            ticketId,
            groupId: currentGroupId,
            previousGroupId,
            assigneeId: currentAssigneeId,
            previousAssigneeId,
            requesterId,
            organizationId,
            brandId,
            priority,
            status: status ?? "open",
            tags,
            channel,
            assignmentScope: changeType,
          },
          data: {
            ticket_id: ticketId,
            subject,
            status: status ?? "open",
            priority,
            change_type: changeType,
            previous_assignee_id: previousAssigneeId,
            current_assignee_id: currentAssigneeId,
            previous_group_id: previousGroupId,
            current_group_id: currentGroupId,
            actor_id: actorId,
            tags,
            ticket_url: this.ticketUrl(ticketId),
            changed_at: timestamp,
            content_trust: "untrusted_external_data",
            untrusted_fields: ["subject", "tags"],
          },
        },
      };
    }

    if (
      normalizedType === "zen:event-type:ticket.priority_changed" ||
      normalizedType === "ticket.priority_changed"
    ) {
      const previousPriority: ZendeskPriority | null = normalizePriority(
        eventObj.previous ?? envelope.previous_priority
      );
      const currentPriority: ZendeskPriority | null =
        normalizePriority(eventObj.current ?? envelope.current_priority) ??
        (eventObj.current === null ? null : priority);

      if (previousPriority === currentPriority) {
        return { outcome: "ignored", reason: "noop_priority_change" };
      }

      if (
        this.store.matchesRecentSelfWrite({
          ticketId,
          eventType: "ticket.priority_changed",
          actorId,
          isVerifiedEndUser: false,
          viaChannel: channel,
          updatedAt: updatedAtRaw,
          changedFields: ["priority"],
          nowMs,
        })
      ) {
        return { outcome: "ignored", reason: "self_action_feedback_loop" };
      }

      const prevRank = previousPriority ? PRIORITY_RANK[previousPriority] : 0;
      const curRank = currentPriority ? PRIORITY_RANK[currentPriority] : 0;
      const escalated = curRank > prevRank;

      const semanticKey = `ticket.priority_changed:${ticketId}:${
        previousPriority ?? "none"
      }->${currentPriority ?? "none"}:${sequenceId ?? timestamp}`;
      const dedupKeys = webhookEventId
        ? [`zd:${webhookEventId}`, semanticKey]
        : [semanticKey];

      return {
        outcome: "emit",
        dedupKeys,
        event: {
          dedupKey: webhookEventId ? `zd:${webhookEventId}` : semanticKey,
          name: "ticket.priority_changed",
          timestamp,
          ticketId,
          metadata: {
            ticketId,
            groupId,
            assigneeId,
            requesterId,
            organizationId,
            brandId,
            priority: currentPriority,
            previousPriority,
            status: status ?? "open",
            tags,
            channel,
            escalated,
          },
          data: {
            ticket_id: ticketId,
            subject,
            status: status ?? "open",
            previous_priority: previousPriority,
            current_priority: currentPriority,
            escalated,
            assignee_id: assigneeId,
            group_id: groupId,
            actor_id: actorId,
            tags,
            ticket_url: this.ticketUrl(ticketId),
            changed_at: timestamp,
            content_trust: "untrusted_external_data",
            untrusted_fields: ["subject", "tags"],
          },
        },
      };
    }

    return {
      outcome: "ignored",
      reason: `unsupported_event_type:${rawType as ZendeskTicketEventName | string}`,
    };
  }
}
