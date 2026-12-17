export const MCP_EVENTS_CALLBACK_ERROR_CODE = -32015;

export const MAX_MCP_EVENT_PAYLOAD_BYTES = 256 * 1024; // 256 KiB per OpenAI MCP Events spec

export type ZendeskTicketEventName =
  | "ticket.created"
  | "ticket.client_replied"
  | "ticket.reopened"
  | "ticket.assignment_changed"
  | "ticket.priority_changed";

export type ZendeskPriority = "low" | "normal" | "high" | "urgent";
export type ZendeskStatus =
  | "new"
  | "open"
  | "pending"
  | "hold"
  | "solved"
  | "closed";

export interface McpEventDefinition {
  name: ZendeskTicketEventName;
  description: string;
  delivery: ["webhook"];
  inputSchema: Record<string, unknown>;
  payloadSchema: Record<string, unknown>;
}

export interface SubscriptionDeliveryInput {
  mode: "webhook";
  url: string;
  secret: string;
}

export interface UnsubscribeDeliveryInput {
  mode: "webhook";
  url: string;
}

export interface StoredSubscription {
  id: string;
  principal: string;
  name: ZendeskTicketEventName;
  arguments: Record<string, unknown>;
  canonicalArguments: string;
  delivery: {
    mode: "webhook";
    url: string;
    secret: string;
    previousSecret?: string;
    previousSecretExpiresAt?: string;
  };
  createdAt: string;
  updatedAt: string;
  refreshBefore: string | null;
}

export interface VerifiedCallbackRecord {
  principal: string;
  url: string;
  verifiedAt: string;
  expiresAt: string;
}

export interface McpEventEnvelope<TData extends Record<string, unknown> = Record<string, unknown>> {
  eventId: string;
  name: ZendeskTicketEventName;
  timestamp: string;
  data: TData;
  cursor: null;
}

export interface NormalizedTicketEvent {
  dedupKey: string;
  name: ZendeskTicketEventName;
  timestamp: string;
  ticketId: number;
  metadata: {
    ticketId: number;
    groupId: number | null;
    previousGroupId?: number | null;
    assigneeId: number | null;
    previousAssigneeId?: number | null;
    requesterId: number | null;
    organizationId: number | null;
    brandId: number | null;
    priority: ZendeskPriority | null;
    previousPriority?: ZendeskPriority | null;
    status: ZendeskStatus | null;
    previousStatus?: ZendeskStatus | null;
    tags: string[];
    channel: string | null;
    assignmentScope?: "agent" | "group";
    escalated?: boolean;
  };
  data: Record<string, unknown>;
}

export interface SelfWriteRecord {
  ticketId: number;
  action: "update_fields" | "reply";
  timestampMs: number;
  updatedStamp?: string;
  commentId?: number;
  actorId?: number;
  fieldsChanged?: string[];
}

export interface PendingDeliveryRecord {
  deliveryId: string;
  subscriptionId: string;
  envelope: McpEventEnvelope;
  attemptsCompleted: number;
  nextAttemptAtMs: number;
  createdAt: string;
}

export interface CallbackHttpRequest {
  url: string;
  method: "POST";
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
}

export interface CallbackHttpResponse {
  status: number;
  bodyText: string;
  headers: Record<string, string | undefined>;
}

export type CallbackHttpTransport = (
  req: CallbackHttpRequest
) => Promise<CallbackHttpResponse>;

export type CallbackVerificationFailureReason =
  | "invalid_url"
  | "ssrf_blocked"
  | "timeout"
  | "network_error"
  | "redirect_blocked"
  | "http_error"
  | "challenge_failed";

export class CallbackEndpointError extends Error {
  public readonly code = MCP_EVENTS_CALLBACK_ERROR_CODE;
  public readonly data: { reason: CallbackVerificationFailureReason };

  constructor(reason: CallbackVerificationFailureReason, message: string) {
    super(message);
    this.name = "CallbackEndpointError";
    this.data = { reason };
  }
}
