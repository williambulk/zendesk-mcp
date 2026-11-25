import fs from "node:fs/promises";
import path from "node:path";
import { ZendeskMcpConfig } from "./config.js";
import { parseTicketIdentifier } from "./security.js";
import { ZendeskApiClient, NormalizedReplyPreviewResult } from "./zendesk-client.js";

export interface SavedDraft {
  ticket_id: number;
  body: string;
  visibility: "public" | "internal";
  status?: "open" | "pending" | "hold" | "solved";
  include_signature: boolean;
  uploads?: string[];
  notes?: string;
  created_at: string;
  updated_at: string;
}

export interface SaveDraftResult {
  saved: true;
  draft: SavedDraft;
  preview: NormalizedReplyPreviewResult;
}

export function draftsDir(config: ZendeskMcpConfig): string {
  return path.join(path.dirname(config.tokenFilePath), `watch-${config.subdomain}`, "drafts");
}

export async function saveDraft(
  config: ZendeskMcpConfig,
  client: ZendeskApiClient,
  input: {
    ticket_id: number | string;
    body: string;
    visibility?: "public" | "internal";
    status?: "open" | "pending" | "hold" | "solved";
    include_signature?: boolean;
    uploads?: string[];
    notes?: string;
  }
): Promise<SaveDraftResult> {
  const id = parseTicketIdentifier(input.ticket_id, config.subdomain);
  const dir = draftsDir(config);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });

  const draftFile = path.join(dir, `${id}.json`);
  let createdAt = new Date().toISOString();
  try {
    const existing = JSON.parse(await fs.readFile(draftFile, "utf8")) as SavedDraft;
    if (existing.created_at) createdAt = existing.created_at;
  } catch {
    // Brand new draft
  }

  const now = new Date().toISOString();
  const draft: SavedDraft = {
    ticket_id: id,
    body: input.body.trim(),
    visibility: input.visibility ?? "public",
    ...(input.status ? { status: input.status } : {}),
    include_signature: Boolean(input.include_signature),
    ...(input.uploads && input.uploads.length > 0 ? { uploads: input.uploads } : {}),
    ...(input.notes ? { notes: input.notes.trim() } : {}),
    created_at: createdAt,
    updated_at: now,
  };

  const tempFile = path.join(dir, `draft-${id}-${process.pid}-${Date.now()}.tmp`);
  await fs.writeFile(tempFile, JSON.stringify(draft, null, 2), { mode: 0o600 });
  await fs.rename(tempFile, draftFile);

  const preview = await client.previewTicketReply({
    ticket_id: id,
    body: draft.body,
    visibility: draft.visibility,
    include_signature: draft.include_signature,
    ...(draft.status ? { status: draft.status } : {}),
    ...(draft.uploads ? { uploads: draft.uploads } : {}),
  });

  return { saved: true, draft, preview };
}

export async function getDraft(
  config: ZendeskMcpConfig,
  client: ZendeskApiClient,
  ticketIdOrUrl: number | string
): Promise<{ found: boolean; draft?: SavedDraft; preview?: NormalizedReplyPreviewResult; ticket_id: number }> {
  const id = parseTicketIdentifier(ticketIdOrUrl, config.subdomain);
  const draftFile = path.join(draftsDir(config), `${id}.json`);
  try {
    const draft = JSON.parse(await fs.readFile(draftFile, "utf8")) as SavedDraft;
    let preview: NormalizedReplyPreviewResult | undefined;
    try {
      preview = await client.previewTicketReply({
        ticket_id: id,
        body: draft.body,
        visibility: draft.visibility,
        include_signature: draft.include_signature,
        ...(draft.status ? { status: draft.status } : {}),
        ...(draft.uploads ? { uploads: draft.uploads } : {}),
      });
    } catch {
      // If preview lookup fails (e.g. ticket deleted or offline), still return draft
    }
    return { found: true, draft, preview, ticket_id: id };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { found: false, ticket_id: id };
    }
    throw err;
  }
}

export async function listDrafts(
  config: ZendeskMcpConfig,
  limit = 50
): Promise<{ drafts: Array<Omit<SavedDraft, "body"> & { body_snippet: string }>; total_count: number }> {
  const dir = draftsDir(config);
  try {
    const files = await fs.readdir(dir);
    const draftFiles = files.filter((f) => /^[1-9]\d*\.json$/.test(f));
    const drafts: Array<Omit<SavedDraft, "body"> & { body_snippet: string }> = [];
    for (const f of draftFiles) {
      try {
        const draft = JSON.parse(await fs.readFile(path.join(dir, f), "utf8")) as SavedDraft;
        const snippet =
          draft.body.length > 120 ? `${draft.body.slice(0, 117)}...` : draft.body;
        const { body: _, ...rest } = draft;
        drafts.push({ ...rest, body_snippet: snippet });
      } catch {
        // Skip unreadable files
      }
    }
    drafts.sort((a, b) => b.updated_at.localeCompare(a.updated_at));
    return {
      drafts: drafts.slice(0, limit),
      total_count: drafts.length,
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { drafts: [], total_count: 0 };
    }
    throw err;
  }
}

export async function deleteDraft(
  config: ZendeskMcpConfig,
  ticketIdOrUrl: number | string
): Promise<{ deleted: boolean; ticket_id: number; message?: string }> {
  const id = parseTicketIdentifier(ticketIdOrUrl, config.subdomain);
  const draftFile = path.join(draftsDir(config), `${id}.json`);
  try {
    await fs.unlink(draftFile);
    return { deleted: true, ticket_id: id };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { deleted: false, ticket_id: id, message: "No draft existed for this ticket." };
    }
    throw err;
  }
}
