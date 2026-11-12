import { z } from "zod";

const id = z.number().int().positive().safe();
export const ticketIdSchema = z.union([id, z.string().min(1)]);
export const stampSchema = z.iso.datetime({ offset: true });
export const ticketFieldsSchema = z.strictObject({
  subject: z.string().trim().min(1).max(1000).optional(),
  status: z.enum(["new", "open", "pending", "hold", "solved"]).optional(),
  priority: z.enum(["low", "normal", "high", "urgent"]).nullable().optional(),
  type: z.enum(["problem", "incident", "question", "task"]).nullable().optional(),
  assignee_id: id.nullable().optional(),
  group_id: id.optional(),
  organization_id: id.nullable().optional(),
  ticket_form_id: id.optional(),
  custom_status_id: id.optional(),
  due_at: stampSchema.nullable().optional(),
  tags: z.array(z.string().min(1).max(200)).max(100).optional(),
  custom_fields: z.array(z.strictObject({
    id,
    value: z.union([z.string().max(16000), z.number().finite(), z.boolean(), z.array(z.string()).max(100), z.null()]),
  })).max(100).optional(),
}).refine(v => Object.keys(v).length > 0, "Provide at least one field to update.")
  .refine(v => !v.custom_fields || new Set(v.custom_fields.map(f => f.id)).size === v.custom_fields.length, "Duplicate custom field IDs are not allowed.");

export const updateTicketSchema = z.strictObject({
  ticket_id: ticketIdSchema,
  updated_stamp: stampSchema.describe("Exact updated_at from the ticket you reviewed. A newer update causes a conflict; review it before trying again."),
  fields: ticketFieldsSchema,
});
export const replyTicketSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or exact ticket URL."),
  updated_stamp: stampSchema.describe("Exact updated_at from the ticket you reviewed. A newer update causes a conflict; review it before trying again."),
  body: z.string().trim().min(1).max(16000).describe("Comment text to post."),
  visibility: z.enum(["public", "internal"]).describe("Public replies may email the requester and CCs. Internal notes are visible to agents."),
  status: z.enum(["open", "pending", "hold", "solved"]).optional().describe("Optional new status for the ticket."),
  include_signature: z.boolean().optional().default(false).describe("If true and the agent has a signature configured that is not already at the end of the body, appends the agent's signature to the comment body before posting."),
});

export const previewReplyTicketSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or exact https://{subdomain}.zendesk.com/agent/tickets/{id} URL."),
  body: z.string().trim().min(1).max(16000).describe("Proposed reply or note body."),
  visibility: z.enum(["public", "internal"]).default("public").describe("Whether the reply is 'public' (customer and CCs emailed) or 'internal' (private note visible only to agents)."),
  include_signature: z.boolean().optional().default(true).describe("Whether to include the agent's signature in the rendered preview. (Zendesk API does not auto-append agent signatures to API comments unless present in the comment body)."),
  status: z.enum(["open", "pending", "hold", "solved"]).optional().describe("Optional proposed status to transition the ticket to."),
});

export type TicketUpdateInput = z.input<typeof updateTicketSchema>;
export type TicketReplyInput = z.input<typeof replyTicketSchema>;
export type TicketPreviewReplyInput = z.input<typeof previewReplyTicketSchema>;
