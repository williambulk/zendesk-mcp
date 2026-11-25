import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig } from "../src/config.js";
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
