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
  add_follower_ids: z
    .array(id)
    .min(1)
    .max(20)
    .optional()
    .describe(
      "Additive-only array of verified existing Zendesk agent/admin user IDs to add as ticket followers (mapped to Zendesk's followers: [{ user_id, action: 'put' }]). Keeps followers separate from customer email CCs, preserves existing followers, sends no public reply or internal note, and treats already-present followers as a no-op."
    ),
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
  visibility: z.enum(["public", "internal"]).describe("Public replies may email the requester and CCs. Internal notes are visible to agents (also useful for staging drafts in Zendesk)."),
  status: z.enum(["open", "pending", "hold", "solved"]).optional().describe("Optional new status for the ticket."),
  include_signature: z.boolean().optional().default(false).describe("If true and the agent has a signature configured that is not already at the end of the body, appends the agent's signature to the comment body before posting."),
  uploads: z.array(z.string().min(1)).max(25).optional().describe("Optional array of attachment upload tokens from zendesk_upload_attachment to attach to this comment."),
  clear_draft: z.boolean().optional().default(true).describe("If true (default), automatically removes any locally saved draft for this ticket upon posting."),
});

export const previewReplyTicketSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or exact https://{subdomain}.zendesk.com/agent/tickets/{id} URL."),
  body: z.string().trim().min(1).max(16000).describe("Proposed reply or note body."),
  visibility: z.enum(["public", "internal"]).default("public").describe("Whether the reply is 'public' (customer and CCs emailed) or 'internal' (private note visible only to agents)."),
  include_signature: z.boolean().optional().default(false).describe("Whether to append the agent's signature to the rendered preview body. Default false to prevent doubling when the drafted body already includes a sign-off."),
  status: z.enum(["open", "pending", "hold", "solved"]).optional().describe("Optional proposed status to transition the ticket to."),
  uploads: z.array(z.string().min(1)).max(25).optional().describe("Optional array of attachment upload tokens to attach to this comment."),
});

export const uploadAttachmentSchema = z.strictObject({
  file_path: z.string().optional().describe("Absolute or relative path to a local file to upload."),
  content_base64: z.string().optional().describe("Base64-encoded file content (alternative to file_path)."),
  content_text: z.string().optional().describe("Plain text content to upload as a file (alternative to file_path or content_base64)."),
  file_name: z.string().max(255).optional().describe("Filename (e.g. 'report.pdf', 'error.log'). Required if file_path is not specified; overrides basename if file_path is specified."),
  content_type: z.string().max(100).optional().describe("Optional MIME type (e.g. 'application/pdf'). Inferred from filename extension if omitted."),
  upload_token: z.string().optional().describe("Optional existing upload token to associate multiple attachments in a single batch."),
}).refine(
  v => Boolean(v.file_path || v.content_base64 !== undefined || v.content_text !== undefined),
  "Must provide at least one of file_path, content_base64, or content_text."
);

export const saveDraftSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or ticket URL."),
  body: z.string().trim().min(1).max(16000).describe("Draft comment body."),
  visibility: z.enum(["public", "internal"]).default("public").describe("Whether the draft is intended as a 'public' reply (emails customer and CCs) or an 'internal' private note."),
  status: z.enum(["open", "pending", "hold", "solved"]).optional().describe("Optional ticket status to transition to when sent."),
  include_signature: z.boolean().optional().default(false).describe("Whether to include the agent's signature when rendering the draft preview. Default false."),
  uploads: z.array(z.string().min(1)).max(25).optional().describe("Optional list of upload tokens from zendesk_upload_attachment to attach to this draft."),
  notes: z.string().max(2000).optional().describe("Optional internal notes, instructions, or review context for this draft."),
});

export const getDraftSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or ticket URL."),
});

export const listDraftsSchema = z.strictObject({
  limit: z.number().int().min(1).max(100).default(50).optional().describe("Maximum number of drafts to return (default 50)."),
});

export const deleteDraftSchema = z.strictObject({
  ticket_id: ticketIdSchema.describe("Positive integer ticket ID (e.g. 12345) or ticket URL."),
});

export type TicketUpdateInput = z.input<typeof updateTicketSchema>;
export type TicketReplyInput = z.input<typeof replyTicketSchema>;
export type TicketPreviewReplyInput = z.input<typeof previewReplyTicketSchema>;
export type UploadAttachmentInput = z.input<typeof uploadAttachmentSchema>;
export type SaveDraftInput = z.input<typeof saveDraftSchema>;
export type GetDraftInput = z.input<typeof getDraftSchema>;
export type ListDraftsInput = z.input<typeof listDraftsSchema>;
export type DeleteDraftInput = z.input<typeof deleteDraftSchema>;
