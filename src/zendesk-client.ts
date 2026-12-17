import path from "node:path";
import { ZendeskMcpConfig } from "./config.js";
import {
  PolicyViolationError,
  RateLimitExceededError,
  RateLimitMetadata,
  ReauthorizationRequiredError,
  ZendeskApiError,
} from "./errors.js";
import { SafeLogger } from "./logger.js";
import { ZendeskOAuthManager } from "./oauth.js";
import {
  updateTicketSchema,
  replyTicketSchema,
  previewReplyTicketSchema,
  TicketUpdateInput,
  TicketReplyInput,
  TicketPreviewReplyInput,
} from "./ticket-inputs.js";
import { downloadAttachment, MAX_ATTACHMENT_BYTES } from "./attachment-reader.js";
import { deleteDraft } from "./drafts.js";
import {
  boundPlainText,
  enforceTicketSearchQuery,
  getTenantOrigin,
  inspectAttachmentUrl,
  parseTicketIdentifier,
  redactSecrets,
  sanitizeFileName,
  stripHtmlToText,
  validateOutboundRequest,
} from "./security.js";

class Semaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(private readonly maxConcurrency: number) {}

  public async acquire(): Promise<() => void> {
    if (this.active < this.maxConcurrency) {
      this.active += 1;
      return () => this.release();
    }
    return new Promise<() => void>((resolve) => {
      this.queue.push(() => {
        this.active += 1;
        resolve(() => this.release());
      });
    });
  }

  private release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.queue.shift();
    if (next) {
      next();
    }
  }
}

export function parseRateLimitHeaders(headers: Headers): RateLimitMetadata {
  const parseHeaderInt = (names: string[]): number | undefined => {
    for (const name of names) {
      const val = headers.get(name);
      if (val !== null) {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed >= 0) {
          return parsed;
        }
      }
    }
    return undefined;
  };

  const limit = parseHeaderInt(["x-rate-limit", "ratelimit-limit"]);
  const remaining = parseHeaderInt([
    "x-rate-limit-remaining",
    "ratelimit-remaining",
  ]);
  const resetSeconds = parseHeaderInt(["ratelimit-reset", "x-rate-limit-reset"]);

  let retryAfterSeconds: number | undefined;
  const retryAfterRaw = headers.get("retry-after");
  if (retryAfterRaw !== null) {
    const trimmed = retryAfterRaw.trim();
    if (/^\d+$/.test(trimmed)) {
      retryAfterSeconds = Number.parseInt(trimmed, 10);
    } else {
      const dateMs = Date.parse(trimmed);
      if (!Number.isNaN(dateMs)) {
        retryAfterSeconds = Math.max(
          0,
          Math.ceil((dateMs - Date.now()) / 1000)
        );
      }
    }
  }

  return {
    limit,
    remaining,
    resetSeconds,
    retryAfterSeconds,
  };
}

export interface NormalizedCustomField {
  id: number;
  value: unknown;
  label?: string;
}

export interface TicketUserSummary {
  id: number;
  name?: string;
  email?: string | null;
  role?: string | null;
}

export interface TicketRecipientsSummary {
  to: TicketUserSummary | null;
  ccs: TicketUserSummary[];
  followers: TicketUserSummary[];
  original_recipient_address: string | null;
  public_reply_will_notify: string[];
}

export interface NormalizedTicketResult {
  ticket: {
    id: number;
    url: string;
    agent_url: string;
    subject: string;
    status: string;
    priority: string | null;
    type: string | null;
    recipient: string | null;
    requester_id: number | null;
    submitter_id: number | null;
    assignee_id: number | null;
    collaborator_ids: number[];
    email_cc_ids: number[];
    follower_ids: number[];
    requester?: TicketUserSummary | null;
    email_ccs?: TicketUserSummary[];
    collaborators?: TicketUserSummary[];
    recipients?: TicketRecipientsSummary;
    organization_id: number | null;
    group_id: number | null;
    created_at: string;
    updated_at: string;
    tags: string[];
    custom_fields: NormalizedCustomField[];
    initial_description: string;
    description_note: string;
  };
  fetch_time: string;
  truncated: boolean;
  rate_limit?: RateLimitMetadata;
}

export interface NormalizedAttachment {
  id: number | null;
  file_name: string;
  content_type: string | null;
  size_bytes: number | null;
  inline: boolean;
  width: number | null;
  height: number | null;
  content_url: string | null;
  is_external_url: boolean;
  security_note: string;
}

export interface NormalizedComment {
  id: number;
  author_id: number | null;
  created_at: string;
  public: boolean;
  visibility: "PUBLIC" | "INTERNAL_PRIVATE_NOTE";
  plain_body: string;
  truncated: boolean;
  attachments: NormalizedAttachment[];
  inline_attachments: NormalizedAttachment[];
}

export interface NormalizedCommentsPageResult {
  ticket_id: number;
  comments: NormalizedComment[];
  comments_returned: number;
  page_size: number;
  sort_order: "asc" | "desc";
  has_more: boolean;
  next_cursor: string | null;
  continuation_notice: string;
  fetch_time: string;
  truncated: boolean;
  rate_limit?: RateLimitMetadata;
}

export interface NormalizedSearchTicketSummary {
  id: number;
  agent_url: string;
  subject: string;
  status: string;
  priority: string | null;
  ticket_type: string | null;
  requester_id: number | null;
  assignee_id: number | null;
  organization_id: number | null;
  group_id: number | null;
  created_at: string;
  updated_at: string;
  tags: string[];
  description_preview: string;
  truncated: boolean;
}

export interface NormalizedSearchResult {
  enforced_query: string;
  tickets: NormalizedSearchTicketSummary[];
  tickets_returned: number;
  total_count: number;
  page: number;
  per_page: number;
  has_more: boolean;
  next_page: number | null;
  search_cap_limit: number;
  search_cap_reached: boolean;
  continuation_notice: string;
  indexing_lag_notice: string;
  fetch_time: string;
  truncated: boolean;
  rate_limit?: RateLimitMetadata;
}

export interface NormalizedUserResult {
  user: {
    id: number;
    name: string;
    email: string | null;
    role: string | null;
    active: boolean;
    suspended?: boolean;
    verified: boolean;
    organization_id: number | null;
    default_group_id: number | null;
    time_zone: string | null;
    locale: string | null;
    signature: string | null;
    created_at: string | null;
    updated_at: string | null;
  };
  fetch_time: string;
  rate_limit?: RateLimitMetadata;
}

export interface FollowerUpdateVerification {
  requested_follower_ids: number[];
  added_follower_ids: number[];
  already_following_ids: number[];
  follower_ids: number[];
  verified_followers: Array<{
    id: number;
    name: string;
    role: string | null;
  }>;
  read_back_verified: boolean;
  audience_preserved: boolean;
  preserved_checks: {
    requester_unchanged: boolean;
    email_ccs_unchanged: boolean;
    other_followers_unchanged: boolean;
    assignee_unchanged: boolean;
    status_unchanged: boolean;
  };
}

function timestampsMatch(a: string, b: string): boolean {
  if (a === b) return true;
  const parsedA = Date.parse(a);
  const parsedB = Date.parse(b);
  return (
    Number.isFinite(parsedA) &&
    Number.isFinite(parsedB) &&
    parsedA === parsedB
  );
}

function sameNumericSet(a: readonly number[], b: readonly number[]): boolean {
  const setA = new Set(a);
  const setB = new Set(b);
  if (setA.size !== setB.size) return false;
  for (const value of setA) {
    if (!setB.has(value)) return false;
  }
  return true;
}

export interface NormalizedReplyPreviewResult {
  ticket_id: number;
  ticket_subject: string;
  visibility: "public" | "internal";
  current_ticket_status: string;
  proposed_status?: string;
  current_ticket_updated_at: string;
  recipients: {
    to: TicketUserSummary | null;
    ccs: TicketUserSummary[];
    original_recipient_address: string | null;
    public_reply_will_notify: string[];
    summary: string;
  };
  agent: {
    id: number;
    name: string;
    email: string | null;
    signature: string | null;
  };
  signature: {
    configured: boolean;
    signature_text: string | null;
    included_in_rendered_body: boolean;
    zendesk_api_note: string;
  };
  rendered: {
    body_only: string;
    signature: string | null;
    full_message: string;
  };
  attachments?: {
    count: number;
    upload_tokens: string[];
  };
  ready_to_send: {
    tool: "zendesk_reply_ticket";
    parameters: {
      ticket_id: number;
      updated_stamp: string;
      body: string;
      visibility: "public" | "internal";
      status?: "open" | "pending" | "hold" | "solved";
      uploads?: string[];
    };
  };
  fetch_time: string;
  rate_limit?: RateLimitMetadata;
}

export interface ZendeskClientOptions {
  config: ZendeskMcpConfig;
  oauthManager: ZendeskOAuthManager;
  logger: SafeLogger;
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number) => Promise<void>;
  customFieldsCacheTtlMs?: number;
}

export class ZendeskApiClient {
  private readonly config: ZendeskMcpConfig;
  private readonly oauthManager: ZendeskOAuthManager;
  private readonly logger: SafeLogger;
  private readonly fetchFn: typeof fetch;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly semaphore: Semaphore;
  private readonly customFieldsCacheTtlMs: number;

  private customFieldLabels: Map<number, string> | null = null;
  private customFieldLabelsExpiresAt = 0;

  constructor(options: ZendeskClientOptions) {
    this.config = options.config;
    this.oauthManager = options.oauthManager;
    this.logger = options.logger;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
    this.sleepFn =
      options.sleepFn ??
      ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.semaphore = new Semaphore(this.config.maxConcurrentRequests);
    this.customFieldsCacheTtlMs =
      options.customFieldsCacheTtlMs ?? 10 * 60 * 1000;
  }

  public async listTicketFields() {
    const result = await this.getJson<{ ticket_fields?: Array<Record<string, unknown>> }>("/api/v2/ticket_fields.json");
    return { fields: result.data.ticket_fields ?? [], fetch_time: result.fetchTime };
  }

  public async getTicketAttachment(ticketIdOrUrl: number | string, attachmentId: number) {
    const ticketId = parseTicketIdentifier(ticketIdOrUrl, this.config.subdomain);
    if (!Number.isSafeInteger(attachmentId) || attachmentId <= 0) throw new PolicyViolationError("INVALID_ATTACHMENT_ID", "Attachment ID must be a positive safe integer.");
    let cursor: string | undefined;
    let found = false;
    for (let page = 0; page < 100; page++) {
      const comments = await this.listTicketComments(ticketId, { pageSize: 100, cursor });
      found = comments.comments.some(c => [...c.attachments, ...c.inline_attachments].some(a => a.id === attachmentId));
      if (found) break;
      if (!comments.has_more) throw new PolicyViolationError("ATTACHMENT_NOT_ON_TICKET", "Attachment is not present in this ticket's accessible comments.");
      if (!comments.next_cursor) throw new PolicyViolationError("ATTACHMENT_LOOKUP_INCOMPLETE", "Comment pagination has no usable continuation cursor.");
      cursor = comments.next_cursor;
    }
    if (!found) throw new PolicyViolationError("ATTACHMENT_LOOKUP_INCOMPLETE", "Attachment lookup exceeded 100 comment pages. No attachment downloaded.");
    const { data, fetchTime } = await this.getJson<{ attachment?: Record<string, unknown> }>(`/api/v2/attachments/${attachmentId}.json`);
    if (!data.attachment || data.attachment.id !== attachmentId) throw new ZendeskApiError(502, "Unexpected attachment metadata response.");
    const attachment = this.normalizeAttachment(data.attachment);
    return { ticket_id: ticketId, attachment: { ...attachment, deleted: data.attachment.deleted === true, malware_scan_result: typeof data.attachment.malware_scan_result === "string" ? data.attachment.malware_scan_result : "unknown" }, fetch_time: fetchTime };
  }

  public async readTicketAttachment(ticketIdOrUrl: number | string, attachmentId: number) {
    const metadata = await this.getTicketAttachment(ticketIdOrUrl, attachmentId);
    const attachment = metadata.attachment;
    if (attachment.deleted || attachment.malware_scan_result !== "malware_not_found") throw new PolicyViolationError("ATTACHMENT_NOT_CLEARED", "Attachment is deleted or has not passed Zendesk's malware scan. File content was not downloaded.");
    if (!attachment.content_url) throw new PolicyViolationError("UNSAFE_ATTACHMENT_URL", "No safe content URL is available.");
    if (attachment.size_bytes !== null && attachment.size_bytes > MAX_ATTACHMENT_BYTES) throw new PolicyViolationError("ATTACHMENT_TOO_LARGE", "Attachment exceeds the 10 MiB download limit.");
    const release = await this.semaphore.acquire();
    try {
      const accessToken = await this.oauthManager.getValidAccessToken();
      const content = await downloadAttachment({ url: attachment.content_url, subdomain: this.config.subdomain, accessToken, timeoutMs: this.config.requestTimeoutMs, fetchFn: this.fetchFn });
      return { metadata, ...content };
    } finally { release(); }
  }

  public async updateTicket(input: TicketUpdateInput) {
    const args = updateTicketSchema.parse(input);
    const { add_follower_ids: rawAddFollowerIds, ...otherFields } = args.fields;

    if (!rawAddFollowerIds) {
      return this.putTicket(args.ticket_id, {
        ...otherFields,
        safe_update: true,
        updated_stamp: args.updated_stamp,
      });
    }

    this.requireWrites();
    const ticketId = parseTicketIdentifier(args.ticket_id, this.config.subdomain);
    const uniqueFollowerIds = Array.from(new Set(rawAddFollowerIds));

    // Read current ticket state before mutating so we can enforce optimistic concurrency,
    // treat already-present followers as a no-op, and verify audience preservation on read-back.
    const beforeTicketResult = await this.getTicket(ticketId, {
      resolveCustomFields: false,
    });
    const beforeTicket = beforeTicketResult.ticket;

    if (
      beforeTicket.updated_at &&
      !timestampsMatch(beforeTicket.updated_at, args.updated_stamp)
    ) {
      throw new ZendeskApiError(
        409,
        "Ticket changed since it was reviewed. Read the latest ticket and comments before submitting a new update.",
        { errorCode: "update_conflict" }
      );
    }

    // Verify every requested follower ID belongs to an existing active, non-suspended Zendesk agent or admin.
    const verifiedFollowers: Array<{
      id: number;
      name: string;
      role: string | null;
    }> = [];
    for (const followerId of uniqueFollowerIds) {
      const { user } = await this.getUser(followerId);
      if (!user.active || user.suspended) {
        throw new PolicyViolationError(
          "INVALID_FOLLOWER_USER",
          `Zendesk user #${followerId} is inactive or suspended and cannot be added as a ticket follower.`
        );
      }
      if (user.role !== "agent" && user.role !== "admin") {
        throw new PolicyViolationError(
          "INVALID_FOLLOWER_ROLE",
          `Zendesk user #${followerId} has role "${user.role ?? "unknown"}" and cannot be added as a ticket follower. Ticket followers must be existing Zendesk agents or admins (separate from customer email CCs).`
        );
      }
      verifiedFollowers.push({
        id: user.id,
        name: user.name,
        role: user.role,
      });
    }

    const existingFollowerSet = new Set(beforeTicket.follower_ids);
    const alreadyFollowingIds = uniqueFollowerIds.filter((fid) =>
      existingFollowerSet.has(fid)
    );
    const toAddFollowerIds = uniqueFollowerIds.filter(
      (fid) => !existingFollowerSet.has(fid)
    );
    const hasOtherFields = Object.keys(otherFields).length > 0;

    if (toAddFollowerIds.length === 0 && !hasOtherFields) {
      const followerUpdate: FollowerUpdateVerification = {
        requested_follower_ids: uniqueFollowerIds,
        added_follower_ids: [],
        already_following_ids: alreadyFollowingIds,
        follower_ids: beforeTicket.follower_ids,
        verified_followers: verifiedFollowers,
        read_back_verified: false,
        audience_preserved: true,
        preserved_checks: {
          requester_unchanged: true,
          email_ccs_unchanged: true,
          other_followers_unchanged: true,
          assignee_unchanged: true,
          status_unchanged: true,
        },
      };
      return {
        ticket_id: beforeTicket.id,
        updated_at: beforeTicket.updated_at,
        status: beforeTicket.status,
        noop: true,
        follower_update: followerUpdate,
        fetch_time: beforeTicketResult.fetch_time,
      };
    }

    const payload: Record<string, unknown> = {
      ...otherFields,
      safe_update: true,
      updated_stamp: args.updated_stamp,
      ...(toAddFollowerIds.length > 0
        ? {
            followers: toAddFollowerIds.map((user_id) => ({
              user_id,
              action: "put" as const,
            })),
          }
        : {}),
    };

    const putResult = await this.putTicket(ticketId, payload);

    // Read ticket back to confirm the follower was added and requester, CCs, other followers,
    // assignee, and status did not unexpectedly change.
    const afterTicketResult = await this.getTicket(ticketId, {
      resolveCustomFields: false,
    });
    const afterTicket = afterTicketResult.ticket;
    const afterFollowerSet = new Set(afterTicket.follower_ids);

    const missingAddedFollowers = toAddFollowerIds.filter(
      (fid) => !afterFollowerSet.has(fid)
    );
    if (missingAddedFollowers.length > 0) {
      throw new ZendeskApiError(
        422,
        `Zendesk accepted the update request, but follower ID(s) [${missingAddedFollowers.join(", ")}] were not present on ticket #${ticketId} upon read-back. Verify that CCs and Followers is enabled in Zendesk Admin Center and that the service account has permission to add followers.`,
        { errorCode: "follower_update_not_applied" }
      );
    }

    const expectedFollowerSet = new Set([
      ...beforeTicket.follower_ids,
      ...toAddFollowerIds,
    ]);
    const otherFollowersUnchanged =
      beforeTicket.follower_ids.every((fid) => afterFollowerSet.has(fid)) &&
      afterTicket.follower_ids.every((fid) => expectedFollowerSet.has(fid));

    const requesterUnchanged =
      afterTicket.requester_id === beforeTicket.requester_id;
    const emailCcsUnchanged = sameNumericSet(
      afterTicket.email_cc_ids,
      beforeTicket.email_cc_ids
    );
    const assigneeUnchanged =
      otherFields.assignee_id !== undefined
        ? afterTicket.assignee_id === otherFields.assignee_id
        : afterTicket.assignee_id === beforeTicket.assignee_id;
    const statusUnchanged =
      otherFields.status !== undefined
        ? afterTicket.status === otherFields.status
        : afterTicket.status === beforeTicket.status;

    const unexpectedChanges: string[] = [];
    if (!requesterUnchanged) {
      unexpectedChanges.push(
        `requester_id (${String(beforeTicket.requester_id)} -> ${String(afterTicket.requester_id)})`
      );
    }
    if (!emailCcsUnchanged) {
      unexpectedChanges.push(
        `email_cc_ids ([${beforeTicket.email_cc_ids.join(",")}] -> [${afterTicket.email_cc_ids.join(",")}])`
      );
    }
    if (!otherFollowersUnchanged) {
      unexpectedChanges.push(
        `other_followers ([${beforeTicket.follower_ids.join(",")}] -> [${afterTicket.follower_ids.join(",")}])`
      );
    }
    if (!assigneeUnchanged) {
      unexpectedChanges.push(
        `assignee_id (${String(beforeTicket.assignee_id)} -> ${String(afterTicket.assignee_id)})`
      );
    }
    if (!statusUnchanged) {
      unexpectedChanges.push(
        `status (${beforeTicket.status} -> ${afterTicket.status})`
      );
    }

    if (unexpectedChanges.length > 0) {
      throw new ZendeskApiError(
        502,
        `Ticket #${ticketId} read-back verification failed after follower update; unexpected changes detected: ${unexpectedChanges.join("; ")}.`,
        { errorCode: "follower_verification_mismatch" }
      );
    }

    const followerUpdate: FollowerUpdateVerification = {
      requested_follower_ids: uniqueFollowerIds,
      added_follower_ids: toAddFollowerIds,
      already_following_ids: alreadyFollowingIds,
      follower_ids: afterTicket.follower_ids,
      verified_followers: verifiedFollowers,
      read_back_verified: true,
      audience_preserved: true,
      preserved_checks: {
        requester_unchanged: requesterUnchanged,
        email_ccs_unchanged: emailCcsUnchanged,
        other_followers_unchanged: otherFollowersUnchanged,
        assignee_unchanged: assigneeUnchanged,
        status_unchanged: statusUnchanged,
      },
    };

    return {
      ...putResult,
      updated_at: afterTicket.updated_at || putResult.updated_at,
      status: afterTicket.status || putResult.status,
      noop: false,
      follower_update: followerUpdate,
    };
  }

  public async previewTicketReply(
    input: TicketPreviewReplyInput
  ): Promise<NormalizedReplyPreviewResult> {
    const args = previewReplyTicketSchema.parse(input);
    const id = parseTicketIdentifier(args.ticket_id, this.config.subdomain);

    const ticketResult = await this.getTicket(id);
    const ticket = ticketResult.ticket;

    let agentUser: NormalizedUserResult["user"] | null = null;
    try {
      const userRes = await this.getUser("me");
      agentUser = userRes.user;
    } catch {
      // If user tool / scope fails, fallback to unnamed agent
      agentUser = {
        id: 0,
        name: "Authenticated Agent",
        email: null,
        role: "agent",
        active: true,
        verified: true,
        organization_id: null,
        default_group_id: null,
        time_zone: null,
        locale: null,
        signature: null,
        created_at: null,
        updated_at: null,
      };
    }

    const agentSignature = agentUser.signature?.trim() || null;
    const shouldIncludeSignature =
      Boolean(args.include_signature) && Boolean(agentSignature);

    let renderedBodyWithSignature = args.body.trim();
    if (shouldIncludeSignature && agentSignature) {
      if (!renderedBodyWithSignature.includes(agentSignature)) {
        renderedBodyWithSignature = `${renderedBodyWithSignature}\n\n${agentSignature}`;
      }
    }

    const isPublic = args.visibility === "public";
    const recipientsSummary = ticket.recipients;

    const publicReplyWillNotify = isPublic
      ? recipientsSummary?.public_reply_will_notify ?? []
      : [
          "(None: internal private note is visible only to agents and will NOT email the customer or CCs)",
        ];

    const summaryText = isPublic
      ? publicReplyWillNotify.length > 0
        ? `Public reply will email: ${publicReplyWillNotify.join(", ")}`
        : "Public reply (no external recipients or CCs found on ticket)"
      : "Internal private note (no emails will be sent)";

    return {
      ticket_id: ticket.id,
      ticket_subject: ticket.subject,
      visibility: args.visibility,
      current_ticket_status: ticket.status,
      ...(args.status ? { proposed_status: args.status } : {}),
      current_ticket_updated_at: ticket.updated_at,
      recipients: {
        to: recipientsSummary?.to ?? null,
        ccs: recipientsSummary?.ccs ?? [],
        original_recipient_address: ticket.recipient,
        public_reply_will_notify: publicReplyWillNotify,
        summary: summaryText,
      },
      agent: {
        id: agentUser.id,
        name: agentUser.name,
        email: agentUser.email,
        signature: agentSignature,
      },
      signature: {
        configured: Boolean(agentSignature),
        signature_text: agentSignature,
        included_in_rendered_body: shouldIncludeSignature,
        zendesk_api_note:
          "Zendesk API does not automatically append user profile signatures to comments created via API. To include the signature in the actual ticket comment, pass the full rendered message (or pass include_signature: true to zendesk_reply_ticket).",
      },
      rendered: {
        body_only: args.body.trim(),
        signature: agentSignature,
        full_message: renderedBodyWithSignature,
      },
      ...(args.uploads && args.uploads.length > 0
        ? {
            attachments: {
              count: args.uploads.length,
              upload_tokens: args.uploads,
            },
          }
        : {}),
      ready_to_send: {
        tool: "zendesk_reply_ticket",
        parameters: {
          ticket_id: ticket.id,
          updated_stamp: ticket.updated_at,
          body: renderedBodyWithSignature,
          visibility: args.visibility,
          ...(args.status ? { status: args.status } : {}),
          ...(args.uploads && args.uploads.length > 0 ? { uploads: args.uploads } : {}),
        },
      },
      fetch_time: ticketResult.fetch_time,
      rate_limit: ticketResult.rate_limit,
    };
  }

  public async uploadAttachment(options: {
    filename: string;
    data: Buffer;
    contentType?: string;
    token?: string;
  }) {
    this.requireWrites();
    if (!options.filename || !options.filename.trim()) {
      throw new PolicyViolationError("INVALID_FILENAME", "Attachment filename cannot be empty.");
    }
    const safeFilename = sanitizeFileName(options.filename);
    if (options.data.length > MAX_ATTACHMENT_BYTES) {
      throw new PolicyViolationError("ATTACHMENT_TOO_LARGE", `Attachment exceeds the 10 MiB upload limit (${options.data.length} bytes).`);
    }

    const urlObj = new URL(`/api/v2/uploads.json`, getTenantOrigin(this.config.subdomain));
    urlObj.searchParams.set("filename", safeFilename);
    if (options.token) {
      urlObj.searchParams.set("token", options.token);
    }
    const validatedUrl = validateOutboundRequest(urlObj, "POST", this.config.subdomain, true);

    const release = await this.semaphore.acquire();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.config.requestTimeoutMs);
    try {
      const accessToken = await this.oauthManager.getValidAccessToken();
      const contentType = options.contentType || this.inferContentType(safeFilename);
      const response = await this.fetchFn(validatedUrl.toString(), {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: "application/json",
          "Content-Type": contentType,
        },
        body: options.data,
      });

      if (!response.ok) {
        throw new ZendeskApiError(response.status, `Attachment upload returned HTTP ${response.status}.`, { errorCode: `upload_http_${response.status}` });
      }

      const data = (await response.json()) as {
        upload?: {
          token: string;
          expires_at?: string;
          attachment?: {
            id: number;
            file_name: string;
            content_url: string;
            content_type: string;
            size: number;
          };
        };
      };

      if (!data.upload || !data.upload.token || !data.upload.attachment) {
        throw new ZendeskApiError(502, "Unexpected attachment upload response structure from Zendesk.");
      }

      return {
        upload_token: data.upload.token,
        attachment: {
          id: data.upload.attachment.id,
          file_name: data.upload.attachment.file_name,
          content_url: data.upload.attachment.content_url,
          content_type: data.upload.attachment.content_type,
          size: data.upload.attachment.size,
        },
        ...(data.upload.expires_at ? { expires_at: data.upload.expires_at } : {}),
        fetch_time: new Date().toISOString(),
      };
    } finally {
      clearTimeout(timeout);
      release();
    }
  }

  private inferContentType(filename: string): string {
    const ext = path.extname(filename).toLowerCase();
    switch (ext) {
      case ".pdf": return "application/pdf";
      case ".png": return "image/png";
      case ".jpg":
      case ".jpeg": return "image/jpeg";
      case ".gif": return "image/gif";
      case ".webp": return "image/webp";
      case ".txt":
      case ".log": return "text/plain";
      case ".csv": return "text/csv";
      case ".json": return "application/json";
      case ".zip": return "application/zip";
      case ".xml": return "application/xml";
      case ".html": return "text/html";
      default: return "application/octet-stream";
    }
  }

  public async replyTicket(input: TicketReplyInput) {
    const args = replyTicketSchema.parse(input);
    this.requireWrites();
    const { user } = await this.getUser("me");

    let commentBody = args.body;
    if (args.include_signature && user.signature && user.signature.trim()) {
      const sig = user.signature.trim();
      if (!commentBody.includes(sig)) {
        commentBody = `${commentBody.trim()}\n\n${sig}`;
      }
    }

    const result = await this.putTicket(args.ticket_id, {
      safe_update: true,
      updated_stamp: args.updated_stamp,
      ...(args.status ? { status: args.status } : {}),
      comment: {
        body: commentBody,
        public: args.visibility === "public",
        author_id: user.id,
        ...(args.uploads && args.uploads.length > 0 ? { uploads: args.uploads } : {}),
      },
    });

    if (args.clear_draft !== false) {
      await deleteDraft(this.config, args.ticket_id).catch(() => {});
    }

    return result;
  }

  private requireWrites(): void {
    if (!this.config.enableWrites || !this.config.oauthScopes.includes("tickets:write")) {
      throw new PolicyViolationError("WRITES_DISABLED", "Ticket writes require ZENDESK_ENABLE_WRITES=true and tickets:write consent.");
    }
  }

  private async putTicket(ticketIdOrUrl: number | string, ticket: Record<string, unknown>) {
    this.requireWrites();
    const id = parseTicketIdentifier(ticketIdOrUrl, this.config.subdomain);
    const url = validateOutboundRequest(new URL(`/api/v2/tickets/${id}.json`, getTenantOrigin(this.config.subdomain)), "PUT", this.config.subdomain, true);
    const release = await this.semaphore.acquire();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.config.requestTimeoutMs);
    try {
      const accessToken = await this.oauthManager.getValidAccessToken();
      // Never retry writes automatically: a timeout or 5xx may follow a committed reply.
      const response = await this.fetchFn(url.toString(), {
        method: "PUT", redirect: "manual", signal: controller.signal,
        headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ ticket }),
      });
      const rateLimit = parseRateLimitHeaders(response.headers);
      if (response.status === 409) {
        throw new ZendeskApiError(
          409,
          "Ticket changed since it was reviewed. Read the latest ticket and comments before submitting a new update.",
          { errorCode: "update_conflict", rateLimit }
        );
      }
      if (!response.ok) {
        let rawBody = "";
        try {
          rawBody = await response.text();
        } catch {
          rawBody = "";
        }
        const safeSnippet = redactSecrets(
          rawBody.slice(0, 400),
          this.oauthManager.getKnownSecrets()
        ).trim();
        const detailsSuffix = safeSnippet ? ` Details: ${safeSnippet}` : "";

        if (response.status === 401) {
          throw new ReauthorizationRequiredError(
            "http_401_write",
            `Zendesk API returned 401 Unauthorized updating ticket #${id}. No automatic retry was made. Run 'npm run auth' to reauthorize.${detailsSuffix}`
          );
        }
        if (response.status === 403) {
          throw new ZendeskApiError(
            403,
            `Permission denied (HTTP 403) updating ticket #${id}. Verify your Zendesk agent role/permissions and OAuth scope ('tickets:write'). No automatic retry was made.${detailsSuffix}`,
            { errorCode: "forbidden", rateLimit }
          );
        }
        if (response.status === 422) {
          throw new ZendeskApiError(
            422,
            `Zendesk validation error (HTTP 422) updating ticket #${id}. No automatic retry was made.${detailsSuffix}`,
            { errorCode: "validation_error", rateLimit }
          );
        }
        throw new ZendeskApiError(
          response.status,
          `Ticket update returned HTTP ${response.status}. No automatic retry was made. For 5xx or redirects, verify the ticket and comments before resubmitting.${detailsSuffix}`,
          { errorCode: `http_${response.status}`, rateLimit }
        );
      }
      const data = await response.json() as { ticket?: { id: number; updated_at: string; status: string }; audit?: { id: number } };
      if (data.ticket?.id !== id) throw new Error("Unexpected update response");
      return { ticket_id: id, updated_at: data.ticket.updated_at, status: data.ticket.status, audit_id: data.audit?.id, fetch_time: new Date().toISOString() };
    } catch (err) {
      if (err instanceof ZendeskApiError || err instanceof ReauthorizationRequiredError) throw err;
      throw new ZendeskApiError(0, "Ticket update outcome is unknown. Read the ticket and comments before retrying to avoid duplicate replies.", { errorCode: "write_outcome_unknown" });
    } finally { clearTimeout(timeout); release(); }
  }

  /**
   * Retrieves a single ticket's metadata and initial description by positive ticket ID or configured-tenant URL.
   */
  public async getTicket(
    ticketIdOrUrl: number | string,
    options?: { resolveCustomFields?: boolean }
  ): Promise<NormalizedTicketResult> {
    const ticketId = parseTicketIdentifier(
      ticketIdOrUrl,
      this.config.subdomain
    );
    const shouldResolveFields =
      options?.resolveCustomFields ?? this.config.resolveCustomFields;

    const { data, rateLimit, fetchTime } = await this.getJson<{
      ticket?: Record<string, unknown>;
      users?: Array<Record<string, unknown>>;
    }>(`/api/v2/tickets/${ticketId}.json?include=users`);

    const rawTicket = data.ticket;
    if (!rawTicket || typeof rawTicket !== "object") {
      throw new ZendeskApiError(
        502,
        `Unexpected response payload from Zendesk for ticket #${ticketId}.`
      );
    }

    const recipient =
      typeof rawTicket.recipient === "string" ? rawTicket.recipient : null;

    const requesterId =
      typeof rawTicket.requester_id === "number"
        ? rawTicket.requester_id
        : null;
    const submitterId =
      typeof rawTicket.submitter_id === "number"
        ? rawTicket.submitter_id
        : null;
    const assigneeId =
      typeof rawTicket.assignee_id === "number" ? rawTicket.assignee_id : null;

    const collaboratorIds = Array.isArray(rawTicket.collaborator_ids)
      ? rawTicket.collaborator_ids.filter(
          (id): id is number => typeof id === "number"
        )
      : [];
    const emailCcIds = Array.isArray(rawTicket.email_cc_ids)
      ? rawTicket.email_cc_ids.filter(
          (id): id is number => typeof id === "number"
        )
      : [];
    const followerIds = Array.isArray(rawTicket.follower_ids)
      ? rawTicket.follower_ids.filter(
          (id): id is number => typeof id === "number"
        )
      : [];

    const userMap = new Map<number, TicketUserSummary>();
    if (Array.isArray(data.users)) {
      for (const u of data.users) {
        if (typeof u?.id === "number") {
          userMap.set(u.id, {
            id: u.id,
            name: typeof u.name === "string" ? u.name : undefined,
            email: typeof u.email === "string" ? u.email : null,
            role: typeof u.role === "string" ? u.role : null,
          });
        }
      }
    }

    const resolveUserSummary = (id: number | null): TicketUserSummary | null => {
      if (id === null) return null;
      const user = userMap.get(id);
      return user ?? { id };
    };

    const requesterSummary = resolveUserSummary(requesterId);
    const emailCcsSummary = emailCcIds.map((id) => resolveUserSummary(id)!);
    const collaboratorsSummary = collaboratorIds.map(
      (id) => resolveUserSummary(id)!
    );
    const followersSummary = followerIds.map((id) => resolveUserSummary(id)!);

    const publicReplyWillNotify: string[] = [];
    if (requesterSummary) {
      const namePart = requesterSummary.name
        ? requesterSummary.name
        : `User #${requesterSummary.id}`;
      const emailPart = requesterSummary.email
        ? ` <${requesterSummary.email}>`
        : "";
      publicReplyWillNotify.push(`${namePart}${emailPart} (Requester)`);
    }
    for (const cc of emailCcsSummary) {
      const namePart = cc.name ? cc.name : `User #${cc.id}`;
      const emailPart = cc.email ? ` <${cc.email}>` : "";
      publicReplyWillNotify.push(`${namePart}${emailPart} (CC)`);
    }

    const recipientsSummary: TicketRecipientsSummary = {
      to: requesterSummary,
      ccs: emailCcsSummary,
      followers: followersSummary,
      original_recipient_address: recipient,
      public_reply_will_notify: publicReplyWillNotify,
    };

    let fieldLabels: Map<number, string> | null = null;
    const rawCustomFields = Array.isArray(rawTicket.custom_fields)
      ? (rawTicket.custom_fields as Array<{ id?: unknown; value?: unknown }>)
      : [];

    if (shouldResolveFields && rawCustomFields.length > 0) {
      fieldLabels = await this.getCustomFieldLabelMapSafe();
    }

    const customFields: NormalizedCustomField[] = rawCustomFields
      .filter((f) => typeof f?.id === "number")
      .map((f) => {
        const id = f.id as number;
        const label = fieldLabels?.get(id);
        return label !== undefined
          ? { id, value: f.value ?? null, label }
          : { id, value: f.value ?? null };
      });

    const rawDescription =
      typeof rawTicket.description === "string"
        ? rawTicket.description
        : "";
    const boundedDesc = boundPlainText(
      rawDescription,
      this.config.maxBodyChars
    );

    const origin = getTenantOrigin(this.config.subdomain);

    return {
      ticket: {
        id: typeof rawTicket.id === "number" ? rawTicket.id : ticketId,
        url: `${origin}/api/v2/tickets/${ticketId}.json`,
        agent_url: `${origin}/agent/tickets/${ticketId}`,
        subject:
          typeof rawTicket.subject === "string"
            ? rawTicket.subject
            : "(no subject)",
        status:
          typeof rawTicket.status === "string" ? rawTicket.status : "unknown",
        priority:
          typeof rawTicket.priority === "string" ? rawTicket.priority : null,
        type: typeof rawTicket.type === "string" ? rawTicket.type : null,
        recipient,
        requester_id: requesterId,
        submitter_id: submitterId,
        assignee_id: assigneeId,
        collaborator_ids: collaboratorIds,
        email_cc_ids: emailCcIds,
        follower_ids: followerIds,
        requester: requesterSummary,
        email_ccs: emailCcsSummary,
        collaborators: collaboratorsSummary,
        recipients: recipientsSummary,
        organization_id:
          typeof rawTicket.organization_id === "number"
            ? rawTicket.organization_id
            : null,
        group_id:
          typeof rawTicket.group_id === "number" ? rawTicket.group_id : null,
        created_at:
          typeof rawTicket.created_at === "string" ? rawTicket.created_at : "",
        updated_at:
          typeof rawTicket.updated_at === "string" ? rawTicket.updated_at : "",
        tags: Array.isArray(rawTicket.tags)
          ? rawTicket.tags.filter((t): t is string => typeof t === "string")
          : [],
        custom_fields: customFields,
        initial_description: boundedDesc.text,
        description_note:
          "IMPORTANT: initial_description is only the first message on the ticket. Call zendesk_list_ticket_comments to inspect the complete conversation thread, replies, internal notes, and attachments.",
      },
      fetch_time: fetchTime,
      truncated: boundedDesc.truncated,
      rate_limit: rateLimit,
    };
  }

  /**
   * Lists ticket comments using cursor pagination (`page[size]`, `page[after]`).
   */
  public async listTicketComments(
    ticketIdOrUrl: number | string,
    options?: {
      pageSize?: number;
      cursor?: string;
      sortOrder?: "asc" | "desc";
      includeInlineImages?: boolean;
    }
  ): Promise<NormalizedCommentsPageResult> {
    const ticketId = parseTicketIdentifier(
      ticketIdOrUrl,
      this.config.subdomain
    );
    const pageSize = Math.min(
      100,
      Math.max(1, Math.trunc(options?.pageSize ?? 50))
    );
    const sortOrder = options?.sortOrder ?? "asc";
    const includeInlineImages = options?.includeInlineImages ?? true;

    const query = new URLSearchParams();
    query.set("page[size]", String(pageSize));
    if (options?.cursor && options.cursor.trim()) {
      query.set("page[after]", options.cursor.trim());
    }
    if (includeInlineImages) {
      query.set("include_inline_images", "true");
    }
    query.set("sort", sortOrder === "desc" ? "-created_at" : "created_at");

    const { data, rateLimit, fetchTime } = await this.getJson<{
      comments?: Array<Record<string, unknown>>;
      meta?: {
        has_more?: boolean;
        after_cursor?: string | null;
      };
      links?: {
        next?: string | null;
      };
      next_page?: string | null;
    }>(`/api/v2/tickets/${ticketId}/comments.json`, query);

    const rawComments = Array.isArray(data.comments) ? data.comments : [];
    let anyTruncated = false;

    const comments: NormalizedComment[] = rawComments.map((raw) => {
      const isPublic = raw.public !== false;
      const rawPlain =
        typeof raw.plain_body === "string" && raw.plain_body.trim() !== ""
          ? raw.plain_body
          : typeof raw.body === "string"
          ? stripHtmlToText(raw.body)
          : typeof raw.html_body === "string"
          ? stripHtmlToText(raw.html_body)
          : "";

      const bounded = boundPlainText(rawPlain, this.config.maxBodyChars);
      if (bounded.truncated) {
        anyTruncated = true;
      }

      const rawAttachments = Array.isArray(raw.attachments)
        ? (raw.attachments as Array<Record<string, unknown>>)
        : [];
      const normalizedAllAttachments = rawAttachments.map((att) =>
        this.normalizeAttachment(att)
      );

      return {
        id: typeof raw.id === "number" ? raw.id : 0,
        author_id: typeof raw.author_id === "number" ? raw.author_id : null,
        created_at:
          typeof raw.created_at === "string" ? raw.created_at : "",
        public: isPublic,
        visibility: isPublic ? "PUBLIC" : "INTERNAL_PRIVATE_NOTE",
        plain_body: bounded.text,
        truncated: bounded.truncated,
        attachments: normalizedAllAttachments.filter((a) => !a.inline),
        inline_attachments: normalizedAllAttachments.filter((a) => a.inline),
      };
    });

    let nextCursor: string | null =
      typeof data.meta?.after_cursor === "string" &&
      data.meta.after_cursor.trim()
        ? data.meta.after_cursor.trim()
        : null;

    if (!nextCursor && typeof data.links?.next === "string") {
      try {
        const nextUrl = new URL(data.links.next);
        const extracted = nextUrl.searchParams.get("page[after]");
        if (extracted) {
          nextCursor = extracted;
        }
      } catch {
        // Ignore malformed links.next
      }
    }

    const hasMore =
      typeof data.meta?.has_more === "boolean"
        ? data.meta.has_more
        : Boolean(nextCursor || data.next_page);

    const continuationNotice = hasMore
      ? `MORE COMMENTS REMAIN: This response contains ${comments.length} comment(s) and is NOT the complete thread. Call zendesk_list_ticket_comments with cursor="${
          nextCursor ?? ""
        }" to fetch the next page.`
      : `END OF THREAD: All ${comments.length} comment(s) on this page retrieved; no further pages remain.`;

    return {
      ticket_id: ticketId,
      comments,
      comments_returned: comments.length,
      page_size: pageSize,
      sort_order: sortOrder,
      has_more: hasMore,
      next_cursor: hasMore ? nextCursor : null,
      continuation_notice: continuationNotice,
      fetch_time: fetchTime,
      truncated: anyTruncated,
      rate_limit: rateLimit,
    };
  }

  /**
   * Searches Zendesk tickets enforcing `type:ticket` and reporting the 1,000-result search cap and indexing lag.
   */
  public async searchTickets(options: {
    query: string;
    page?: number;
    perPage?: number;
    sortBy?:
      | "updated_at"
      | "created_at"
      | "priority"
      | "status"
      | "ticket_type";
    sortOrder?: "asc" | "desc";
  }): Promise<NormalizedSearchResult> {
    const enforcedQuery = enforceTicketSearchQuery(options.query);
    const page = Math.max(1, Math.trunc(options.page ?? 1));
    const perPage = Math.min(
      100,
      Math.max(1, Math.trunc(options.perPage ?? 25))
    );

    const SEARCH_CAP_LIMIT = 1000;
    if ((page - 1) * perPage >= SEARCH_CAP_LIMIT) {
      throw new PolicyViolationError(
        "SEARCH_RESULT_CAP_EXCEEDED",
        `Zendesk standard search is capped at ${SEARCH_CAP_LIMIT} results (requested page ${page} with per_page ${perPage}). Narrow your search query with date ranges, status, or tags.`
      );
    }

    const queryParams = new URLSearchParams();
    queryParams.set("query", enforcedQuery);
    queryParams.set("page", String(page));
    queryParams.set("per_page", String(perPage));
    if (options.sortBy) {
      queryParams.set("sort_by", options.sortBy);
    }
    if (options.sortOrder) {
      queryParams.set("sort_order", options.sortOrder);
    }

    const { data, rateLimit, fetchTime } = await this.getJson<{
      results?: Array<Record<string, unknown>>;
      count?: number;
      next_page?: string | null;
    }>("/api/v2/search.json", queryParams);

    const rawResults = Array.isArray(data.results) ? data.results : [];
    const origin = getTenantOrigin(this.config.subdomain);
    const previewLimit = Math.min(1000, this.config.maxBodyChars);
    let anyTruncated = false;

    const tickets: NormalizedSearchTicketSummary[] = rawResults
      .filter(
        (item) =>
          !item.result_type ||
          String(item.result_type).toLowerCase() === "ticket"
      )
      .map((item) => {
        const id = typeof item.id === "number" ? item.id : 0;
        const rawDesc =
          typeof item.description === "string" ? item.description : "";
        const boundedPreview = boundPlainText(rawDesc, previewLimit);
        if (boundedPreview.truncated) {
          anyTruncated = true;
        }
        return {
          id,
          agent_url: `${origin}/agent/tickets/${id}`,
          subject:
            typeof item.subject === "string" ? item.subject : "(no subject)",
          status: typeof item.status === "string" ? item.status : "unknown",
          priority: typeof item.priority === "string" ? item.priority : null,
          ticket_type:
            typeof item.type === "string"
              ? item.type
              : typeof item.ticket_type === "string"
              ? item.ticket_type
              : null,
          requester_id:
            typeof item.requester_id === "number" ? item.requester_id : null,
          assignee_id:
            typeof item.assignee_id === "number" ? item.assignee_id : null,
          organization_id:
            typeof item.organization_id === "number"
              ? item.organization_id
              : null,
          group_id: typeof item.group_id === "number" ? item.group_id : null,
          created_at:
            typeof item.created_at === "string" ? item.created_at : "",
          updated_at:
            typeof item.updated_at === "string" ? item.updated_at : "",
          tags: Array.isArray(item.tags)
            ? item.tags.filter((t): t is string => typeof t === "string")
            : [],
          description_preview: boundedPreview.text,
          truncated: boundedPreview.truncated,
        };
      });

    const totalCount =
      typeof data.count === "number" ? data.count : tickets.length;
    const reachedCap =
      totalCount > SEARCH_CAP_LIMIT || page * perPage >= SEARCH_CAP_LIMIT;
    const hasMoreWithinCap =
      Boolean(data.next_page) && page * perPage < SEARCH_CAP_LIMIT;
    const nextPage = hasMoreWithinCap ? page + 1 : null;

    let continuationNotice: string;
    if (hasMoreWithinCap) {
      continuationNotice = `More results available (showing page ${page}, ${tickets.length} of ${totalCount} total matches). Pass page=${nextPage} to continue.${
        totalCount > SEARCH_CAP_LIMIT
          ? ` Note: Zendesk search only serves the first ${SEARCH_CAP_LIMIT} results; narrow the query to inspect beyond ${SEARCH_CAP_LIMIT}.`
          : ""
      }`;
    } else if (reachedCap && totalCount > page * perPage) {
      continuationNotice = `SEARCH CAP REACHED: Zendesk search is capped at ${SEARCH_CAP_LIMIT} accessible results (total matches reported: ${totalCount}). Narrow your query with created/updated dates, status, or tags to inspect additional tickets.`;
    } else {
      continuationNotice = `End of search results (${tickets.length} returned on page ${page} of ${totalCount} total match(es)).`;
    }

    return {
      enforced_query: enforcedQuery,
      tickets,
      tickets_returned: tickets.length,
      total_count: totalCount,
      page,
      per_page: perPage,
      has_more: hasMoreWithinCap,
      next_page: nextPage,
      search_cap_limit: SEARCH_CAP_LIMIT,
      search_cap_reached: reachedCap,
      continuation_notice: continuationNotice,
      indexing_lag_notice:
        "NOTE: Zendesk search indexing may lag by several minutes after ticket creation or updates. For a known ticket ID, use zendesk_get_ticket directly to avoid indexing delay.",
      fetch_time: fetchTime,
      truncated: anyTruncated,
      rate_limit: rateLimit,
    };
  }

  /**
   * Resolves a Zendesk user by ID or `"me"` (current authenticated user).
   */
  public async getUser(
    userIdOrMe: number | string = "me"
  ): Promise<NormalizedUserResult> {
    let pathSegment: string;
    if (
      typeof userIdOrMe === "string" &&
      userIdOrMe.trim().toLowerCase() === "me"
    ) {
      pathSegment = "me";
    } else {
      const numeric =
        typeof userIdOrMe === "number"
          ? userIdOrMe
          : Number(String(userIdOrMe).trim());
      if (!Number.isSafeInteger(numeric) || numeric <= 0) {
        throw new PolicyViolationError(
          "INVALID_USER_ID",
          `User identifier must be "me" or a positive integer ID (got "${String(
            userIdOrMe
          )}").`
        );
      }
      pathSegment = String(numeric);
    }

    const { data, rateLimit, fetchTime } = await this.getJson<{
      user?: Record<string, unknown>;
    }>(`/api/v2/users/${pathSegment}.json`);

    const rawUser = data.user;
    if (!rawUser || typeof rawUser !== "object" || typeof rawUser.id !== "number") {
      throw new ZendeskApiError(
        404,
        `User "${pathSegment}" could not be resolved or is not accessible with current OAuth scopes.`
      );
    }

    return {
      user: {
        id: rawUser.id,
        name: typeof rawUser.name === "string" ? rawUser.name : "(unnamed)",
        email: typeof rawUser.email === "string" ? rawUser.email : null,
        role: typeof rawUser.role === "string" ? rawUser.role : null,
        active: rawUser.active !== false,
        suspended: rawUser.suspended === true,
        verified: Boolean(rawUser.verified),
        organization_id:
          typeof rawUser.organization_id === "number"
            ? rawUser.organization_id
            : null,
        default_group_id:
          typeof rawUser.default_group_id === "number"
            ? rawUser.default_group_id
            : null,
        time_zone:
          typeof rawUser.time_zone === "string" ? rawUser.time_zone : null,
        locale: typeof rawUser.locale === "string" ? rawUser.locale : null,
        signature:
          typeof rawUser.signature === "string" ? rawUser.signature : null,
        created_at:
          typeof rawUser.created_at === "string" ? rawUser.created_at : null,
        updated_at:
          typeof rawUser.updated_at === "string" ? rawUser.updated_at : null,
      },
      fetch_time: fetchTime,
      rate_limit: rateLimit,
    };
  }

  private normalizeAttachment(
    raw: Record<string, unknown>
  ): NormalizedAttachment {
    const fileName = sanitizeFileName(
      typeof raw.file_name === "string" ? raw.file_name : undefined
    );
    const inspectedUrl = inspectAttachmentUrl(
      typeof raw.content_url === "string" ? raw.content_url : undefined,
      this.config.subdomain
    );

    return {
      id: typeof raw.id === "number" ? raw.id : null,
      file_name: fileName,
      content_type:
        typeof raw.content_type === "string" ? raw.content_type : null,
      size_bytes: typeof raw.size === "number" ? raw.size : null,
      inline: Boolean(raw.inline),
      width: typeof raw.width === "number" ? raw.width : null,
      height: typeof raw.height === "number" ? raw.height : null,
      content_url: inspectedUrl.contentUrl,
      is_external_url: inspectedUrl.isExternalUrl,
      security_note: inspectedUrl.securityNote,
    };
  }

  private async getCustomFieldLabelMapSafe(): Promise<Map<
    number,
    string
  > | null> {
    if (
      this.customFieldLabels &&
      Date.now() < this.customFieldLabelsExpiresAt
    ) {
      return this.customFieldLabels;
    }

    try {
      const { data } = await this.getJson<{
        ticket_fields?: Array<{ id?: unknown; title?: unknown }>;
      }>("/api/v2/ticket_fields.json");

      const map = new Map<number, string>();
      if (Array.isArray(data.ticket_fields)) {
        for (const field of data.ticket_fields) {
          if (
            typeof field?.id === "number" &&
            typeof field?.title === "string"
          ) {
            map.set(field.id, field.title);
          }
        }
      }
      this.customFieldLabels = map;
      this.customFieldLabelsExpiresAt =
        Date.now() + this.customFieldsCacheTtlMs;
      return map;
    } catch (err) {
      this.logger.debug(
        "Could not resolve custom ticket field titles; preserving raw custom field IDs and values.",
        {
          reason: err instanceof Error ? err.message : String(err),
        }
      );
      return null;
    }
  }

  private async getJson<T>(
    pathname: string,
    query?: URLSearchParams
  ): Promise<{
    data: T;
    rateLimit: RateLimitMetadata;
    fetchTime: string;
  }> {
    const origin = getTenantOrigin(this.config.subdomain);
    const fullUrl = new URL(pathname, origin);
    if (query) {
      fullUrl.search = query.toString();
    }

    // Strict allowlist & GET-only verification before acquiring token or network slot
    const validatedUrl = validateOutboundRequest(
      fullUrl,
      "GET",
      this.config.subdomain
    );

    const release = await this.semaphore.acquire();
    try {
      return await this.executeGetWithRetries<T>(validatedUrl);
    } finally {
      release();
    }
  }

  private async executeGetWithRetries<T>(validatedUrl: URL): Promise<{
    data: T;
    rateLimit: RateLimitMetadata;
    fetchTime: string;
  }> {
    let refreshedAfter401 = false;
    let attempt = 0;

    while (true) {
      const accessToken = await this.oauthManager.getValidAccessToken();
      const controller = new AbortController();
      const timeoutId = setTimeout(
        () => controller.abort(),
        this.config.requestTimeoutMs
      );

      let response: Response;
      try {
        response = await this.fetchFn(validatedUrl.toString(), {
          method: "GET",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: "application/json",
            "User-Agent": "zendesk-mcp/0.1.0",
          },
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timeoutId);
        const cause =
          err instanceof Error && "cause" in err && err.cause
            ? ` (${
                err.cause instanceof Error
                  ? err.cause.message
                  : String(err.cause)
              })`
            : "";
        const msg = redactSecrets(
          `${err instanceof Error ? err.message : String(err)}${cause}`,
          this.oauthManager.getKnownSecrets()
        );

        if (attempt < this.config.maxRetries) {
          attempt += 1;
          const waitMs = Math.min(2000, 500 * Math.pow(2, attempt - 1));
          this.logger.warn(
            `Transient network error requesting ${validatedUrl.pathname}; retrying in ${waitMs}ms (attempt ${attempt}/${this.config.maxRetries}): ${msg}`
          );
          await this.sleepFn(waitMs);
          continue;
        }

        throw new ZendeskApiError(
          0,
          `Network error requesting ${validatedUrl.pathname}: ${msg}`
        );
      } finally {
        clearTimeout(timeoutId);
      }

      const fetchTime = new Date().toISOString();
      const rateLimit = parseRateLimitHeaders(response.headers);

      // Block unexpected redirects so credentials are never forwarded elsewhere
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location") ?? "(unknown)";
        throw new PolicyViolationError(
          "UNEXPECTED_REDIRECT",
          `Refusing to follow HTTP ${response.status} redirect from ${validatedUrl.pathname} to "${location}".`
        );
      }

      // Handle 401 Unauthorized by attempting a single coordinated token refresh
      if (response.status === 401) {
        if (!refreshedAfter401) {
          refreshedAfter401 = true;
          this.logger.warn(
            "Received HTTP 401 from Zendesk API; refreshing OAuth token and retrying once.",
            { path: validatedUrl.pathname }
          );
          await this.oauthManager.getValidAccessToken({
            forceRefresh: true,
            failedAccessToken: accessToken,
          });
          continue;
        }
        throw new ReauthorizationRequiredError(
          "http_401_after_refresh",
          `Zendesk API returned 401 Unauthorized for ${validatedUrl.pathname} even after refreshing the OAuth token. Run 'npm run auth' to reauthorize.`
        );
      }

      // Handle 429 Too Many Requests using Retry-After
      if (response.status === 429) {
        const retrySec = rateLimit.retryAfterSeconds ?? Math.pow(2, attempt + 1);
        const waitMs = Math.max(250, retrySec * 1000);

        if (
          attempt >= this.config.maxRetries ||
          waitMs > this.config.maxRetryAfterMs
        ) {
          throw new RateLimitExceededError(
            `Zendesk rate limit exceeded on ${validatedUrl.pathname} (HTTP 429). Retry-After is ${retrySec}s (max wait ${Math.round(
              this.config.maxRetryAfterMs / 1000
            )}s, attempt ${attempt + 1}/${this.config.maxRetries + 1}).`,
            rateLimit
          );
        }

        attempt += 1;
        this.logger.warn(
          `Zendesk rate limit hit (HTTP 429); waiting ${waitMs}ms before retry ${attempt}/${this.config.maxRetries}.`,
          {
            path: validatedUrl.pathname,
            retryAfterSeconds: retrySec,
          }
        );
        await this.sleepFn(waitMs);
        continue;
      }

      const rawText = await response.text();

      if (!response.ok) {
        const safeSnippet = redactSecrets(
          rawText.slice(0, 400),
          this.oauthManager.getKnownSecrets()
        );

        if (response.status === 403) {
          throw new ZendeskApiError(
            403,
            `Permission denied (HTTP 403) accessing ${validatedUrl.pathname}. Verify your Zendesk agent role/group visibility and that your OAuth token includes the required read scope (e.g. 'tickets:read' or 'users:read'). Details: ${safeSnippet}`,
            { errorCode: "forbidden", rateLimit }
          );
        }

        if (response.status === 404) {
          throw new ZendeskApiError(
            404,
            `Resource not found (HTTP 404) at ${validatedUrl.pathname}. Verify the ID exists in tenant "${this.config.subdomain}" and is visible to your agent role.`,
            { errorCode: "not_found", rateLimit }
          );
        }

        throw new ZendeskApiError(
          response.status,
          `Zendesk API returned HTTP ${response.status} for ${validatedUrl.pathname}: ${safeSnippet}`,
          { errorCode: `http_${response.status}`, rateLimit }
        );
      }

      let parsed: T;
      try {
        parsed = JSON.parse(rawText) as T;
      } catch {
        throw new ZendeskApiError(
          response.status,
          `Failed to parse JSON response from ${validatedUrl.pathname}.`,
          { rateLimit }
        );
      }

      return {
        data: parsed,
        rateLimit,
        fetchTime,
      };
    }
  }
}
