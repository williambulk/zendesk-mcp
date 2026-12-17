import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig } from "../src/config.js";
import { PolicyViolationError, ZendeskApiError } from "../src/errors.js";
import { startStreamableHttpServer } from "../src/http-transport.js";
import { SafeLogger } from "../src/logger.js";
import { ZendeskOAuthManager, saveTokenSetAtomically } from "../src/oauth.js";
import { ZendeskApiClient } from "../src/zendesk-client.js";
import { createZendeskMcpServer } from "../src/server.js";
import { validateOutboundRequest } from "../src/security.js";

const stamp = "2026-11-11T00:00:00Z";
async function setup(run: (client: ZendeskApiClient, config: ReturnType<typeof loadConfig>, calls: Array<{method: string; body: any; url?: string}>) => Promise<void>, response: number | "timeout" = 200) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "zendesk-writes-"));
  const config = loadConfig({ subdomain: "acme", oauthClientId: "test", tokenFilePath: path.join(dir, "tokens.json"), oauthScopes: ["read", "tickets:write"], enableWrites: true, logLevel: "silent" });
  await saveTokenSetAtomically(config.tokenFilePath, { access_token: "test", token_type: "bearer", scope: "read tickets:write", obtained_at: Date.now(), expires_at: Date.now()+3600_000, subdomain: "acme", grant_type: "authorization_code" });
  const calls: Array<{method: string; body: any; url?: string}> = [];
  const fetchFn: typeof fetch = async (url, init) => {
    const urlStr = String(url);
    let parsedBody: any = null;
    if (init?.body) {
      if (typeof init.body === "string") {
        try { parsedBody = JSON.parse(init.body); } catch { parsedBody = init.body; }
      } else if (Buffer.isBuffer(init.body) || init.body instanceof Uint8Array) {
        parsedBody = init.body;
      }
    }
    calls.push({method: init?.method ?? "GET", body: parsedBody, url: urlStr});
    if (init?.method === "GET") {
      if (urlStr.includes("/api/v2/tickets/")) {
        return Response.json({
          ticket: {
            id: 123,
            subject: "Printer on fire",
            status: "open",
            updated_at: stamp,
            recipient: "help@acme.com",
            requester_id: 101,
            email_cc_ids: [202],
            collaborator_ids: [202],
          },
          users: [
            { id: 101, name: "Alice Customer", email: "alice@example.com" },
            { id: 202, name: "Bob CC", email: "bob@example.com" },
          ],
        });
      }
      return Response.json({user: {id: 777, name: "William", role: "admin", signature: "-- \nWilliam Support"}});
    }
    if (init?.method === "POST" && urlStr.includes("/api/v2/uploads.json")) {
      const parsedUrl = new URL(urlStr);
      const filename = parsedUrl.searchParams.get("filename") || "unnamed.dat";
      const token = parsedUrl.searchParams.get("token") || "token_abc123";
      return Response.json({
        upload: {
          token,
          expires_at: "2026-11-25T12:00:00Z",
          attachment: {
            id: 999,
            file_name: filename,
            content_url: `https://acme.zendesk.com/attachments/token/${filename}`,
            content_type: "application/pdf",
            size: Buffer.isBuffer(init.body) ? init.body.length : 100,
          },
        },
      }, { status: 201 });
    }
    if (response === "timeout") throw new Error("timeout");
    return Response.json({ticket: {id: 123, updated_at: stamp, status: "open"}, audit: {id: 456}}, {status: response});
  };
  const logger = new SafeLogger({level: "silent"});
  const manager = new ZendeskOAuthManager({config, logger, fetchFn});
  try { await run(new ZendeskApiClient({config, logger, oauthManager: manager, fetchFn}), config, calls); }
  finally { await fs.rm(dir, {recursive: true, force: true}); }
}

it("limits write routes even with write mode enabled", () => {
  assert.doesNotThrow(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/tickets/123.json", "PUT", "acme", true));
  assert.doesNotThrow(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/uploads.json?filename=report.pdf", "POST", "acme", true));
  assert.doesNotThrow(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/uploads.json?filename=report.pdf&token=tok123", "POST", "acme", true));
  assert.throws(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/uploads.json", "POST", "acme", true), /filename/);
  assert.throws(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/uploads.json?filename=report.pdf", "POST", "acme", false), /not enabled/);
  assert.throws(() => validateOutboundRequest("https://acme.zendesk.com/api/v2/uploads.json?filename=report.pdf&evil=1", "POST", "acme", true), /Disallowed query parameter/);
  for (const route of ["tickets.json", "tickets/update_many.json", "users/123.json", "tickets/123/comments.json"]) {
    assert.throws(() => validateOutboundRequest(`https://acme.zendesk.com/api/v2/${route}`, "PUT", "acme", true));
  }
  assert.throws(() => validateOutboundRequest("https://evil.zendesk.com/api/v2/tickets/123.json", "PUT", "acme", true));
});

it("requires explicit write enablement and scope", async () => {
  assert.throws(() => loadConfig({subdomain:"acme",oauthClientId:"test",enableWrites:true,oauthScopes:["read"]}), /tickets:write/);
  await setup(async (client, config, calls) => {
    config.enableWrites = false;
    await assert.rejects(client.updateTicket({ticket_id:123,updated_stamp:stamp,fields:{priority:"high"}}), /require/);
    assert.equal(calls.length, 0);
  });
});

it("sends only specified fields with optimistic concurrency protection", async () => {
  await setup(async (client, _, calls) => {
    await client.updateTicket({ticket_id:123,updated_stamp:stamp,fields:{priority:"high",custom_fields:[{id:11,value:"option_tag"}]}});
    assert.deepEqual(calls[0], {method:"PUT",url:"https://acme.zendesk.com/api/v2/tickets/123.json",body:{ticket:{priority:"high",custom_fields:[{id:11,value:"option_tag"}],safe_update:true,updated_stamp:stamp}}});
    await assert.rejects(client.updateTicket({ticket_id:123,updated_stamp:stamp,fields:{comment:{body:"injected"}}} as any));
    assert.equal(calls.length, 1);
  });
});

it("pins comment author to authenticated user and explicitly distinguishes public/internal", async () => {
  await setup(async (client, _, calls) => {
    for (const visibility of ["public", "internal"] as const) await client.replyTicket({ticket_id:123,updated_stamp:stamp,body:"Reviewed reply",visibility});
    const writes=calls.filter(c=>c.method==="PUT");
    assert.equal(writes[0].body.ticket.comment.public, true);
    assert.equal(writes[1].body.ticket.comment.public, false);
    assert.equal(writes[0].body.ticket.comment.author_id, 777);
    await assert.rejects(client.replyTicket({ticket_id:123,updated_stamp:stamp,body:"no visibility"} as any));
    await assert.rejects(client.replyTicket({ticket_id:123,updated_stamp:stamp,body:"bad",visibility:"public",author_id:999} as any));
    assert.equal(calls.filter(c=>c.method==="PUT").length, 2);
  });
});

for (const failure of [409, 429, 500, "timeout"] as const) it(`never retries a write after ${failure}`, async () => {
  await setup(async (client, _, calls) => {
    await assert.rejects(client.replyTicket({ticket_id:123,updated_stamp:stamp,body:"Reply",visibility:"public"}), failure===409 ? /changed/ : failure==="timeout" ? /outcome is unknown/ : /No automatic retry/);
    assert.equal(calls.filter(c=>c.method==="PUT").length, 1);
  }, failure);
});

it("renders preview with CCs, reply recipients, signature, and ready_to_send payload", async () => {
  await setup(async (client) => {
    const preview = await client.previewTicketReply({
      ticket_id: 123,
      body: "We have dispatched a technician.",
      visibility: "public",
      include_signature: true,
      status: "pending",
    });

    assert.equal(preview.ticket_id, 123);
    assert.equal(preview.ticket_subject, "Printer on fire");
    assert.equal(preview.visibility, "public");
    assert.equal(preview.proposed_status, "pending");
    assert.equal(preview.current_ticket_updated_at, stamp);
    assert.equal(preview.recipients.to?.name, "Alice Customer");
    assert.equal(preview.recipients.to?.email, "alice@example.com");
    assert.equal(preview.recipients.ccs[0]?.name, "Bob CC");
    assert.equal(preview.recipients.ccs[0]?.email, "bob@example.com");
    assert.deepEqual(preview.recipients.public_reply_will_notify, [
      "Alice Customer <alice@example.com> (Requester)",
      "Bob CC <bob@example.com> (CC)",
    ]);
    assert.equal(preview.signature.configured, true);
    assert.equal(preview.signature.signature_text, "-- \nWilliam Support");
    assert.equal(
      preview.rendered.full_message,
      "We have dispatched a technician.\n\n-- \nWilliam Support"
    );
    assert.deepEqual(preview.ready_to_send, {
      tool: "zendesk_reply_ticket",
      parameters: {
        ticket_id: 123,
        updated_stamp: stamp,
        body: "We have dispatched a technician.\n\n-- \nWilliam Support",
        visibility: "public",
        status: "pending",
      },
    });

    // Default include_signature is false, preserving exact drafted body without doubling
    const defaultPreview = await client.previewTicketReply({
      ticket_id: 123,
      body: "Drafted message with sign-off.\n\n-- \nWilliam Support",
      visibility: "public",
    });
    assert.equal(defaultPreview.signature.included_in_rendered_body, false);
    assert.equal(
      defaultPreview.rendered.full_message,
      "Drafted message with sign-off.\n\n-- \nWilliam Support"
    );

    // If include_signature is true but body already contains signature, does not double
    const noDoublePreview = await client.previewTicketReply({
      ticket_id: 123,
      body: "Drafted message.\n\n-- \nWilliam Support",
      visibility: "public",
      include_signature: true,
    });
    assert.equal(
      noDoublePreview.rendered.full_message,
      "Drafted message.\n\n-- \nWilliam Support"
    );

    // Internal note preview shows no notifications sent
    const internalPreview = await client.previewTicketReply({
      ticket_id: 123,
      body: "Internal triage note",
      visibility: "internal",
    });
    assert.match(
      internalPreview.recipients.public_reply_will_notify[0],
      /None.*internal/
    );
  });
});

it("appends agent signature to comment body when include_signature is true and not already present", async () => {
  await setup(async (client, _, calls) => {
    await client.replyTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      body: "Your order is on the way.",
      visibility: "public",
      include_signature: true,
    });
    const putCall = calls.find((c) => c.method === "PUT");
    assert.ok(putCall);
    assert.equal(
      putCall.body.ticket.comment.body,
      "Your order is on the way.\n\n-- \nWilliam Support"
    );

    // If already present, does not double
    await client.replyTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      body: "Your order is on the way.\n\n-- \nWilliam Support",
      visibility: "public",
      include_signature: true,
    });
    const secondPut = calls.filter((c) => c.method === "PUT")[1];
    assert.equal(
      secondPut.body.ticket.comment.body,
      "Your order is on the way.\n\n-- \nWilliam Support"
    );
  });
});

it("uploads attachment files and attaches upload tokens to replies", async () => {
  await setup(async (client, _, calls) => {
    const uploadRes = await client.uploadAttachment({
      filename: "invoice.pdf",
      data: Buffer.from("%PDF-1.4 test invoice content"),
      contentType: "application/pdf",
    });
    assert.equal(uploadRes.upload_token, "token_abc123");
    assert.equal(uploadRes.attachment.file_name, "invoice.pdf");
    assert.equal(uploadRes.attachment.id, 999);

    const postCall = calls.find((c) => c.method === "POST" && c.url?.includes("/api/v2/uploads.json"));
    assert.ok(postCall);
    assert.ok(postCall.url?.includes("filename=invoice.pdf"));

    // Preview includes attachments
    const preview = await client.previewTicketReply({
      ticket_id: 123,
      body: "Attached is the requested invoice.",
      visibility: "public",
      uploads: [uploadRes.upload_token],
    });
    assert.deepEqual(preview.attachments, {
      count: 1,
      upload_tokens: ["token_abc123"],
    });
    assert.deepEqual(preview.ready_to_send.parameters.uploads, ["token_abc123"]);

    // Reply includes comment.uploads
    await client.replyTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      body: "Attached is the requested invoice.",
      visibility: "public",
      uploads: [uploadRes.upload_token],
    });

    const putCall = calls.find((c) => c.method === "PUT" && c.body?.ticket?.comment?.uploads);
    assert.ok(putCall);
    assert.deepEqual(putCall.body.ticket.comment.uploads, ["token_abc123"]);
  });
});

it("saves, retrieves, lists, and auto-clears unsent drafts", async () => {
  await setup(async (client, config, calls) => {
    const { saveDraft, getDraft, listDrafts, deleteDraft } = await import("../src/drafts.js");

    // Initially no drafts
    const emptyList = await listDrafts(config);
    assert.equal(emptyList.total_count, 0);

    // Save draft
    const saved = await saveDraft(config, client, {
      ticket_id: 123,
      body: "Draft reply waiting for review.",
      visibility: "public",
      status: "pending",
      uploads: ["token_abc123"],
      notes: "Check with billing before sending.",
    });
    assert.equal(saved.saved, true);
    assert.equal(saved.draft.ticket_id, 123);
    assert.equal(saved.draft.body, "Draft reply waiting for review.");
    assert.equal(saved.draft.status, "pending");
    assert.deepEqual(saved.draft.uploads, ["token_abc123"]);
    assert.equal(saved.draft.notes, "Check with billing before sending.");
    assert.equal(saved.preview.ticket_id, 123);

    // Retrieve draft
    const retrieved = await getDraft(config, client, 123);
    assert.equal(retrieved.found, true);
    assert.equal(retrieved.draft?.body, "Draft reply waiting for review.");
    assert.equal(retrieved.preview?.ticket_id, 123);

    // List drafts
    const listRes = await listDrafts(config);
    assert.equal(listRes.total_count, 1);
    assert.equal(listRes.drafts[0].ticket_id, 123);
    assert.equal(listRes.drafts[0].body_snippet, "Draft reply waiting for review.");

    // Posting reply automatically clears local draft
    await client.replyTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      body: "Final reply posted.",
      visibility: "public",
    });

    const afterReply = await getDraft(config, client, 123);
    assert.equal(afterReply.found, false);

    // Save and manual delete
    await saveDraft(config, client, { ticket_id: 123, body: "Another draft" });
    const delRes = await deleteDraft(config, 123);
    assert.equal(delRes.deleted, true);
    const delAgain = await deleteDraft(config, 123);
    assert.equal(delAgain.deleted, false);
  });
});

it("registers write tools with mutation annotations and executes validated calls over MCP", async () => {
  await setup(async (api, config, calls) => {
    const server = createZendeskMcpServer({config, client:api, logger:new SafeLogger({level:"silent"})});
    const client = new Client({name:"writes-test",version:"1"});
    const [ct,st] = InMemoryTransport.createLinkedPair();
    await server.connect(st); await client.connect(ct);
    try {
      const {tools}=await client.listTools();
      const toolNames = tools.map(t => t.name);

      // Verify all tools are exposed
      assert.ok(toolNames.includes("zendesk_reply_ticket"));
      assert.ok(toolNames.includes("zendesk_update_ticket_fields"));
      assert.ok(toolNames.includes("zendesk_preview_ticket_reply"));
      assert.ok(toolNames.includes("zendesk_upload_attachment"));
      assert.ok(toolNames.includes("zendesk_save_draft"));
      assert.ok(toolNames.includes("zendesk_get_draft"));
      assert.ok(toolNames.includes("zendesk_list_drafts"));
      assert.ok(toolNames.includes("zendesk_delete_draft"));

      // Test upload attachment tool via MCP
      const uploadRes = await client.callTool({
        name: "zendesk_upload_attachment",
        arguments: {
          file_name: "test.txt",
          content_text: "Hello attachment",
        },
      });
      assert.ok(!uploadRes.isError);
      assert.match(String((uploadRes.content as any)[0].text), /token_abc123/);

      // Test save draft tool via MCP
      const saveDraftRes = await client.callTool({
        name: "zendesk_save_draft",
        arguments: {
          ticket_id: 123,
          body: "MCP draft reply",
          visibility: "public",
        },
      });
      assert.ok(!saveDraftRes.isError);
      assert.match(String((saveDraftRes.content as any)[0].text), /MCP draft reply/);

      // Test get draft tool via MCP
      const getDraftRes = await client.callTool({
        name: "zendesk_get_draft",
        arguments: { ticket_id: 123 },
      });
      assert.ok(!getDraftRes.isError);
      assert.match(String((getDraftRes.content as any)[0].text), /MCP draft reply/);

      // Test list drafts tool via MCP
      const listDraftsRes = await client.callTool({
        name: "zendesk_list_drafts",
        arguments: {},
      });
      assert.ok(!listDraftsRes.isError);
      assert.match(String((listDraftsRes.content as any)[0].text), /MCP draft reply/);

      // Test delete draft tool via MCP
      const delDraftRes = await client.callTool({
        name: "zendesk_delete_draft",
        arguments: { ticket_id: 123 },
      });
      assert.ok(!delDraftRes.isError);
      assert.match(String((delDraftRes.content as any)[0].text), /true/);

      // Preview tool is registered as a read-only companion tool
      const previewTool = tools.find((t) => t.name === "zendesk_preview_ticket_reply");
      assert.ok(previewTool);
      assert.equal(previewTool.annotations?.readOnlyHint, true);

      const previewRes = await client.callTool({
        name: "zendesk_preview_ticket_reply",
        arguments: {
          ticket_id: 123,
          body: "Testing MCP preview",
          visibility: "public",
        },
      });
      assert.ok(!previewRes.isError);
      assert.match(String((previewRes.content as any)[0].text), /Alice Customer/);
      assert.match(String((previewRes.content as any)[0].text), /Bob CC/);

      const bad = await client.callTool({name:"zendesk_reply_ticket",arguments:{ticket_id:123,updated_stamp:stamp,body:"missing visibility"}});
      assert.equal(bad.isError,true); assert.equal(calls.filter(c => c.method === "PUT").length,0);
      const good=await client.callTool({name:"zendesk_reply_ticket",arguments:{ticket_id:123,updated_stamp:stamp,body:"Reply",visibility:"public"}});
      assert.ok(!good.isError); assert.equal(calls.filter(c=>c.method==="PUT").length,1);
    } finally {await client.close(); await server.close();}
  });
});

interface FollowerMockState {
  ticket: {
    id: number;
    subject: string;
    status: string;
    updated_at: string;
    recipient: string;
    requester_id: number;
    assignee_id: number | null;
    email_cc_ids: number[];
    collaborator_ids: number[];
    follower_ids: number[];
  };
  users: Record<
    number,
    {
      id: number;
      name: string;
      email: string;
      role: string;
      active: boolean;
      suspended?: boolean;
      verified?: boolean;
    }
  >;
  putStatus?: number;
  putErrorBody?: unknown;
  mutateOnPut?: (
    state: FollowerMockState,
    putTicketBody: Record<string, unknown>
  ) => void;
}

async function setupFollowerEnv(
  state: FollowerMockState,
  run: (
    client: ZendeskApiClient,
    config: ReturnType<typeof loadConfig>,
    calls: Array<{ method: string; url: string; body: any }>,
    oauthManager: ZendeskOAuthManager
  ) => Promise<void>
) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "zendesk-followers-"));
  const config = loadConfig({
    subdomain: "acme",
    oauthClientId: "test",
    tokenFilePath: path.join(dir, "tokens.json"),
    oauthScopes: ["read", "tickets:write"],
    enableWrites: true,
    logLevel: "silent",
  });
  await saveTokenSetAtomically(config.tokenFilePath, {
    access_token: "super_secret_access_token_xyz",
    token_type: "bearer",
    scope: "read tickets:write",
    obtained_at: Date.now(),
    expires_at: Date.now() + 3600_000,
    subdomain: "acme",
    grant_type: "authorization_code",
  });

  const calls: Array<{ method: string; url: string; body: any }> = [];
  const fetchFn: typeof fetch = async (input, init) => {
    const urlStr = String(input);
    const method = init?.method ?? "GET";
    let parsedBody: any = null;
    if (typeof init?.body === "string") {
      try {
        parsedBody = JSON.parse(init.body);
      } catch {
        parsedBody = init.body;
      }
    }
    calls.push({ method, url: urlStr, body: parsedBody });

    const url = new URL(urlStr);
    if (method === "GET" && url.pathname === `/api/v2/tickets/${state.ticket.id}.json`) {
      return Response.json({
        ticket: { ...state.ticket },
        users: Object.values(state.users),
      });
    }

    const userMatch = /^\/api\/v2\/users\/(\d+)\.json$/.exec(url.pathname);
    if (method === "GET" && userMatch) {
      const uid = Number(userMatch[1]);
      const user = state.users[uid];
      if (!user) {
        return Response.json({ error: "RecordNotFound" }, { status: 404 });
      }
      return Response.json({ user });
    }

    if (method === "PUT" && url.pathname === `/api/v2/tickets/${state.ticket.id}.json`) {
      const status = state.putStatus ?? 200;
      if (status !== 200) {
        return Response.json(
          state.putErrorBody ?? { error: `HTTP_${status}` },
          { status }
        );
      }
      const ticketBody = (parsedBody?.ticket ?? {}) as Record<string, unknown>;
      if (state.mutateOnPut) {
        state.mutateOnPut(state, ticketBody);
      } else {
        if (Array.isArray(ticketBody.followers)) {
          for (const entry of ticketBody.followers as Array<{
            user_id: number;
            action: string;
          }>) {
            if (
              entry.action === "put" &&
              !state.ticket.follower_ids.includes(entry.user_id)
            ) {
              state.ticket.follower_ids = [...state.ticket.follower_ids, entry.user_id];
            }
          }
        }
        state.ticket.updated_at = "2026-11-11T00:05:00Z";
      }
      return Response.json({
        ticket: {
          id: state.ticket.id,
          updated_at: state.ticket.updated_at,
          status: state.ticket.status,
        },
        audit: { id: 888 },
      });
    }

    throw new Error(`Unexpected request: ${method} ${urlStr}`);
  };

  const logger = new SafeLogger({ level: "silent" });
  const oauthManager = new ZendeskOAuthManager({ config, logger, fetchFn });
  const client = new ZendeskApiClient({
    config,
    logger,
    oauthManager,
    fetchFn,
  });
  try {
    await run(client, config, calls, oauthManager);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

function createBaseFollowerState(): FollowerMockState {
  return {
    ticket: {
      id: 123,
      subject: "Follow-up test ticket",
      status: "open",
      updated_at: stamp,
      recipient: "support@acme.com",
      requester_id: 101,
      assignee_id: 777,
      email_cc_ids: [202],
      collaborator_ids: [202, 303],
      follower_ids: [303],
    },
    users: {
      101: { id: 101, name: "Alice Customer", email: "alice@example.com", role: "end-user", active: true },
      202: { id: 202, name: "Bob CC", email: "bob@example.com", role: "end-user", active: true },
      303: { id: 303, name: "Existing Follower", email: "existing@acme.com", role: "agent", active: true },
      404: { id: 404, name: "New Agent Follower", email: "newagent@acme.com", role: "agent", active: true },
      405: { id: 405, name: "Admin Follower", email: "admin@acme.com", role: "admin", active: true },
      505: { id: 505, name: "Suspended Agent", email: "suspended@acme.com", role: "agent", active: true, suspended: true },
      506: { id: 506, name: "Inactive Agent", email: "inactive@acme.com", role: "agent", active: false },
      777: { id: 777, name: "Assignee Agent", email: "assignee@acme.com", role: "agent", active: true },
    },
  };
}

it("adds a verified agent follower additively via followers action:put and confirms audience on read-back", async () => {
  const state = createBaseFollowerState();
  await setupFollowerEnv(state, async (client, _, calls) => {
    const res = await client.updateTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      fields: { add_follower_ids: [404] },
    });

    // Verify exact PUT payload: additive followers action:put, safe_update, updated_stamp;
    // no read-only follower_ids, no email_ccs/collaborators, no comment, no extra users.
    const putCalls = calls.filter((c) => c.method === "PUT");
    assert.equal(putCalls.length, 1);
    assert.deepEqual(putCalls[0].body, {
      ticket: {
        followers: [{ user_id: 404, action: "put" }],
        safe_update: true,
        updated_stamp: stamp,
      },
    });
    assert.equal("follower_ids" in putCalls[0].body.ticket, false);
    assert.equal("add_follower_ids" in putCalls[0].body.ticket, false);
    assert.equal("email_ccs" in putCalls[0].body.ticket, false);
    assert.equal("collaborators" in putCalls[0].body.ticket, false);
    assert.equal("comment" in putCalls[0].body.ticket, false);

    // Pre-read + user verify + PUT + read-back GET
    const ticketGets = calls.filter(
      (c) => c.method === "GET" && c.url.includes("/api/v2/tickets/123.json")
    );
    assert.equal(ticketGets.length, 2);

    assert.equal((res as any).noop, false);
    assert.equal(res.updated_at, "2026-11-11T00:05:00Z");
    assert.deepEqual((res as any).follower_update.added_follower_ids, [404]);
    assert.deepEqual((res as any).follower_update.already_following_ids, []);
    assert.deepEqual((res as any).follower_update.follower_ids, [303, 404]);
    assert.equal((res as any).follower_update.read_back_verified, true);
    assert.equal((res as any).follower_update.audience_preserved, true);
    assert.deepEqual((res as any).follower_update.preserved_checks, {
      requester_unchanged: true,
      email_ccs_unchanged: true,
      other_followers_unchanged: true,
      assignee_unchanged: true,
      status_unchanged: true,
    });
  });
});

it("treats already-present follower requests as a no-op and deduplicates mixed/repeated requests", async () => {
  const state = createBaseFollowerState();
  await setupFollowerEnv(state, async (client, _, calls) => {
    // 1. Follower 303 is already on the ticket -> strict no-op (zero PUT requests)
    const noopRes = await client.updateTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      fields: { add_follower_ids: [303] },
    });
    assert.equal(calls.filter((c) => c.method === "PUT").length, 0);
    assert.equal((noopRes as any).noop, true);
    assert.deepEqual((noopRes as any).follower_update.added_follower_ids, []);
    assert.deepEqual((noopRes as any).follower_update.already_following_ids, [303]);
    assert.deepEqual((noopRes as any).follower_update.follower_ids, [303]);

    // 2. Mixed existing (303) + duplicated new (404, 404) -> puts only 404 once
    const mixedRes = await client.updateTicket({
      ticket_id: 123,
      updated_stamp: stamp,
      fields: { add_follower_ids: [303, 404, 404] },
    });
    const putCalls = calls.filter((c) => c.method === "PUT");
    assert.equal(putCalls.length, 1);
    assert.deepEqual(putCalls[0].body.ticket.followers, [
      { user_id: 404, action: "put" },
    ]);
    assert.deepEqual((mixedRes as any).follower_update.added_follower_ids, [404]);
    assert.deepEqual((mixedRes as any).follower_update.already_following_ids, [303]);
    assert.deepEqual((mixedRes as any).follower_update.follower_ids, [303, 404]);

    // 3. Re-submitting 404 with the new updated_at is now a no-op
    const secondRes = await client.updateTicket({
      ticket_id: 123,
      updated_stamp: mixedRes.updated_at,
      fields: { add_follower_ids: [404] },
    });
    assert.equal(calls.filter((c) => c.method === "PUT").length, 1);
    assert.equal((secondRes as any).noop, true);
  });
});

it("handles safe_update conflicts by failing with 409 without retrying until ticket is re-read", async () => {
  // Case A: Stale updated_stamp detected on pre-read -> 409 with zero PUTs, then succeeds after re-read
  const stateA = createBaseFollowerState();
  stateA.ticket.updated_at = "2026-11-11T00:02:00Z";
  await setupFollowerEnv(stateA, async (client, _, calls) => {
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [404] },
        }),
      (err: unknown) =>
        err instanceof ZendeskApiError &&
        err.status === 409 &&
        err.errorCode === "update_conflict"
    );
    assert.equal(calls.filter((c) => c.method === "PUT").length, 0);

    // Re-read ticket, then retry with the fresh updated_at
    const refreshed = await client.getTicket(123, { resolveCustomFields: false });
    const retryRes = await client.updateTicket({
      ticket_id: 123,
      updated_stamp: refreshed.ticket.updated_at,
      fields: { add_follower_ids: [404] },
    });
    assert.equal(calls.filter((c) => c.method === "PUT").length, 1);
    assert.deepEqual((retryRes as any).follower_update.follower_ids, [303, 404]);
  });

  // Case B: Concurrent 409 returned by Zendesk on PUT -> fails with 409 and never auto-retries
  const stateB = createBaseFollowerState();
  stateB.putStatus = 409;
  await setupFollowerEnv(stateB, async (client, _, calls) => {
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [404] },
        }),
      (err: unknown) =>
        err instanceof ZendeskApiError &&
        err.status === 409 &&
        err.errorCode === "update_conflict"
    );
    assert.equal(calls.filter((c) => c.method === "PUT").length, 1);
  });
});

it("rejects non-agent/invalid followers, read-only follower_ids, email_ccs, and audience drift on read-back", async () => {
  const state = createBaseFollowerState();
  await setupFollowerEnv(state, async (client, _, calls) => {
    // Reject read-only follower_ids, raw followers, email_ccs, and comments in fields
    for (const badFields of [
      { follower_ids: [404] },
      { followers: [{ user_id: 404, action: "put" }] },
      { email_ccs: [{ user_email: "alice@example.com", action: "put" }] },
      { add_follower_ids: [] },
    ]) {
      await assert.rejects(() =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: badFields as any,
        })
      );
    }
    assert.equal(calls.length, 0);

    // Reject end-user (customer) as follower
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [101] },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError && err.code === "INVALID_FOLLOWER_ROLE"
    );

    // Reject suspended and inactive agents
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [505] },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError && err.code === "INVALID_FOLLOWER_USER"
    );
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [506] },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError && err.code === "INVALID_FOLLOWER_USER"
    );

    // Reject non-existent user ID
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [999999] },
        }),
      (err: unknown) => err instanceof ZendeskApiError && err.status === 404
    );
    assert.equal(calls.filter((c) => c.method === "PUT").length, 0);
  });

  // Detect silent follower drop on read-back (e.g., CCs and Followers disabled)
  const silentDropState = createBaseFollowerState();
  silentDropState.mutateOnPut = (s) => {
    s.ticket.updated_at = "2026-11-11T00:05:00Z";
    // follower_ids unchanged -> 404 was silently dropped
  };
  await setupFollowerEnv(silentDropState, async (client) => {
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [404] },
        }),
      (err: unknown) =>
        err instanceof ZendeskApiError &&
        err.status === 422 &&
        err.errorCode === "follower_update_not_applied"
    );
  });

  // Detect audience drift (e.g., existing follower dropped or email CC altered)
  for (const [label, mutator] of [
    [
      "replaced existing followers",
      (s: FollowerMockState) => {
        s.ticket.follower_ids = [404]; // dropped 303!
      },
    ],
    [
      "modified customer email CCs",
      (s: FollowerMockState) => {
        s.ticket.follower_ids = [303, 404];
        s.ticket.email_cc_ids = [202, 404];
      },
    ],
    [
      "changed requester",
      (s: FollowerMockState) => {
        s.ticket.follower_ids = [303, 404];
        s.ticket.requester_id = 999;
      },
    ],
    [
      "changed assignee",
      (s: FollowerMockState) => {
        s.ticket.follower_ids = [303, 404];
        s.ticket.assignee_id = 404;
      },
    ],
    [
      "changed status",
      (s: FollowerMockState) => {
        s.ticket.follower_ids = [303, 404];
        s.ticket.status = "pending";
      },
    ],
  ] as const) {
    const driftState = createBaseFollowerState();
    driftState.mutateOnPut = (s) => {
      mutator(s);
      s.ticket.updated_at = "2026-11-11T00:05:00Z";
    };
    await setupFollowerEnv(driftState, async (client) => {
      await assert.rejects(
        () =>
          client.updateTicket({
            ticket_id: 123,
            updated_stamp: stamp,
            fields: { add_follower_ids: [404] },
          }),
        (err: unknown) =>
          err instanceof ZendeskApiError &&
          err.status === 502 &&
          err.errorCode === "follower_verification_mismatch",
        `Expected verification mismatch when ${label}`
      );
    });
  }
});

it("distinguishes Zendesk 403 permission and 422 validation errors on writes without leaking secrets", async () => {
  const permState = createBaseFollowerState();
  permState.putStatus = 403;
  permState.putErrorBody = {
    error: "Forbidden",
    description: "Agent cannot edit followers with token super_secret_access_token_xyz",
  };
  await setupFollowerEnv(permState, async (client) => {
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [404] },
        }),
      (err: unknown) =>
        err instanceof ZendeskApiError &&
        err.status === 403 &&
        err.errorCode === "forbidden" &&
        /Permission denied/i.test(err.message) &&
        !err.message.includes("super_secret_access_token_xyz") &&
        err.message.includes("[REDACTED]")
    );
  });

  const valState = createBaseFollowerState();
  valState.putStatus = 422;
  valState.putErrorBody = {
    error: "RecordInvalid",
    details: { followers: [{ error: "InvalidValue", description: "Followers disabled" }] },
  };
  await setupFollowerEnv(valState, async (client) => {
    await assert.rejects(
      () =>
        client.updateTicket({
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [404] },
        }),
      (err: unknown) =>
        err instanceof ZendeskApiError &&
        err.status === 422 &&
        err.errorCode === "validation_error" &&
        /Followers disabled/.test(err.message)
    );
  });
});

it("exposes fields.add_follower_ids to refreshed MCP clients over InMemory, Streamable HTTP, and stdio", async () => {
  const state = createBaseFollowerState();
  await setupFollowerEnv(state, async (api, baseConfig, calls, oauthManager) => {
    // 1. Streamable HTTP refreshed client schema + live call
    const httpConfig = {
      ...baseConfig,
      transport: "http" as const,
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpBearerToken: "follower-schema-test-bearer-token-1234",
    };
    const httpServer = await startStreamableHttpServer({
      config: httpConfig,
      client: api,
      logger: new SafeLogger({ level: "silent" }),
      knownSecrets: () => oauthManager.getKnownSecrets(),
    });
    const addr = httpServer.address();
    assert.ok(addr && typeof addr === "object");

    const httpClient = new Client({ name: "refreshed-http-client", version: "1.0.0" });
    const httpTransport = new StreamableHTTPClientTransport(
      new URL(`http://127.0.0.1:${addr.port}/mcp`),
      {
        requestInit: {
          headers: {
            Authorization: "Bearer follower-schema-test-bearer-token-1234",
          },
        },
      }
    );

    try {
      await httpClient.connect(httpTransport);
      const { tools } = await httpClient.listTools();
      const updateTool = tools.find((t) => t.name === "zendesk_update_ticket_fields");
      assert.ok(updateTool, "zendesk_update_ticket_fields must be registered");
      const fieldsSchema = (updateTool.inputSchema as any)?.properties?.fields;
      assert.ok(fieldsSchema?.properties?.add_follower_ids, "refreshed client must expose fields.add_follower_ids");
      assert.equal(fieldsSchema.properties.add_follower_ids.type, "array");
      assert.equal(fieldsSchema.properties.add_follower_ids.items.type, "integer");
      assert.equal("follower_ids" in fieldsSchema.properties, false);
      assert.equal("email_ccs" in fieldsSchema.properties, false);

      // Call through MCP with add_follower_ids
      const okRes = await httpClient.callTool({
        name: "zendesk_update_ticket_fields",
        arguments: {
          ticket_id: 123,
          updated_stamp: stamp,
          fields: { add_follower_ids: [405] },
        },
      });
      assert.ok(!okRes.isError);
      const parsed = JSON.parse((okRes.content as any)[0].text);
      assert.deepEqual(parsed.result.follower_update.added_follower_ids, [405]);
      assert.deepEqual(parsed.result.follower_update.follower_ids, [303, 405]);
      assert.equal(parsed.result.follower_update.audience_preserved, true);

      // Calling with read-only follower_ids is rejected at MCP schema boundary
      const badRes = await httpClient.callTool({
        name: "zendesk_update_ticket_fields",
        arguments: {
          ticket_id: 123,
          updated_stamp: parsed.result.updated_at,
          fields: { follower_ids: [404] },
        },
      });
      assert.equal(badRes.isError, true);
      assert.equal(calls.filter((c) => c.method === "PUT").length, 1);
    } finally {
      await httpClient.close();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });

  // 2. Spawned dist/index.js over stdio with writes enabled exposes fields.add_follower_ids
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zendesk-follower-stdio-"));
  const stdioTransport = new StdioClientTransport({
    command: process.execPath,
    args: [path.resolve(process.cwd(), "dist/index.js")],
    env: {
      ...process.env,
      ZENDESK_SUBDOMAIN: "acme",
      ZENDESK_ENABLE_WRITES: "true",
      ZENDESK_OAUTH_SCOPES: "read tickets:write",
      ZENDESK_OAUTH_CLIENT_ID: "zd_stdio_client",
      ZENDESK_TOKEN_FILE: path.join(tmpDir, "tokens.json"),
      ZENDESK_LOG_LEVEL: "error",
    },
    stderr: "pipe",
  });
  const stdioClient = new Client({ name: "refreshed-stdio-client", version: "1.0.0" });
  try {
    await stdioClient.connect(stdioTransport);
    const { tools } = await stdioClient.listTools();
    const updateTool = tools.find((t) => t.name === "zendesk_update_ticket_fields");
    assert.ok(updateTool, "zendesk_update_ticket_fields must be exposed over stdio when writes enabled");
    const fieldsProps = (updateTool.inputSchema as any)?.properties?.fields?.properties;
    assert.ok(fieldsProps?.add_follower_ids, "stdio client must expose fields.add_follower_ids");
  } finally {
    await stdioClient.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
