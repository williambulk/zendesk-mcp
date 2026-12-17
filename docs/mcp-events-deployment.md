# Zendesk MCP Events — Deployment & Operations Guide

This guide describes how to deploy and operate OpenAI's native **MCP Events** extension on `zendesk-mcp` so ChatGPT / Bugsy Dot receives real-time push notifications from Zendesk instead of polling.

Reference specification: <https://developers.openai.com/plugins/build/mcp-events>

---

## 1. Architecture Overview

```text
Zendesk Support
  │  POST https://<public-https-host>/webhooks/zendesk
  │  X-Zendesk-Webhook-Signature (HMAC-SHA256)
  │  X-Zendesk-Webhook-Signature-Timestamp
  ▼
zendesk-mcp (Streamable HTTP, 127.0.0.1:3849)
  ├─ /mcp                  Authenticated MCP JSON-RPC (tools + events/list, events/subscribe, events/unsubscribe)
  ├─ /webhooks/zendesk     Authenticated Zendesk Webhook Receiver (distinct signing secret)
  ├─ /healthz              Health & readiness status (non-sensitive)
  └─ events-<subdomain>/   Encrypted atomic persistence (0700 dir / 0600 files)
       ├─ master.key              Local AES-256-GCM key (if ZENDESK_EVENTS_SECRET_KEY unset)
       ├─ subscriptions.json      Persisted subscriptions with encrypted whsec_ secrets
       ├─ verified-callbacks.json Bounded callback verification cache
       ├─ dedup.json              Persistent event deduplication log (24h TTL)
       └─ pending-deliveries.json Durable outbound delivery retry queue (24h TTL)
  │
  │  POST <ChatGPT callback HTTPS URL> (SSRF-hardened, DNS-pinned, no redirects)
  │  webhook-id, webhook-timestamp, webhook-signature (Standard Webhooks v1 HMAC-SHA256), X-MCP-Subscription-Id
  ▼
ChatGPT / Bugsy Dot
```

### Supported MCP Events

All 5 events use `delivery: ["webhook"]`, expose server-side filter schemas (`inputSchema`), and emit minimal, token-efficient summary payloads (`payloadSchema`, < 1.5 KiB typical). Bugsy can call `zendesk_get_ticket` or `zendesk_list_ticket_comments` whenever full conversation history is needed.

| Event Name | Trigger Condition | Agent/Loop Exclusions |
| --- | --- | --- |
| `ticket.created` | New ticket created (`zen:event-type:ticket.created`) | Excludes agent/staff-created tickets (`submitter_id !== requester_id` or staff role), self/ignored actors, ignored tags, and recent MCP writes. |
| `ticket.client_replied` | Public end-user reply (`zen:event-type:ticket.comment_added`) | Excludes internal notes (`is_public: false`), all staff/agent comments, paired initial ticket-creation comments, self/ignored actors, and recent MCP writes. |
| `ticket.reopened` | Status transition back to `open` (`zen:event-type:ticket.status_changed`; defaults to `solved`/`closed` -> `open`, optional `from_statuses` supports `pending`/`hold`) | Excludes agent/staff-initiated reopens, self/ignored actors, ignored tags, and recent MCP writes. |
| `ticket.assignment_changed` | Agent or group assignment changed (`zen:event-type:ticket.agent_assignment_changed` / `ticket.group_assignment_changed`) | Excludes self-agent actions, ignored actors, ignored tags, no-ops, and recent MCP self-write echoes. |
| `ticket.priority_changed` | Ticket priority changed (`zen:event-type:ticket.priority_changed`), includes `escalated: boolean` | Excludes self-agent actions, ignored actors, ignored tags, no-ops, and recent MCP self-write echoes. |

### Server-Side Subscription Filters

All events support: `ticket_ids`, `group_ids`, `assignee_ids`, `requester_ids`, `organization_ids`, `brand_ids`, `priorities`, `statuses`, `tags_any`, `tags_all`, `exclude_tags`, and `unassigned_only`.

Event-specific filters:
- `ticket.created`: `channels`
- `ticket.reopened`: `from_statuses` (`["solved", "closed", "pending", "hold"]`, default `["solved", "closed"]`)
- `ticket.assignment_changed`: `previous_assignee_ids`, `new_assignee_ids`, `previous_group_ids`, `new_group_ids`, `assignment_scope` (`"agent" | "group" | "any"`)
- `ticket.priority_changed`: `previous_priorities`, `new_priorities`, `escalated_only`

---

## 2. Protocol & Compatibility Notes

- **Transport**: Uses MCP Streamable HTTP (`initialize` handshake negotiating `2025-11-25` / `2025-03-26`) with `"capabilities": { "tools": { "listChanged": true }, "events": {} }`, matching OpenAI's documented Streamable HTTP MCP Events mode.
- **Backward Compatibility**: All 16 existing MCP tools (8 read/watch tools + 8 opt-in write/draft/upload tools) remain completely unchanged over both `stdio` and `http` transports.
- **Stateless HTTP + Shared State**: Because `src/http-transport.ts` creates a fresh `McpServer` per HTTP request (`sessionIdGenerator: undefined`), a single shared `McpEventsService` instance is created at HTTP server startup and shared across all `/mcp` requests and `/webhooks/zendesk` deliveries.
- **Credential Separation**:
  - `MCP_HTTP_BEARER_TOKEN` authenticates ChatGPT -> `/mcp`.
  - `ZENDESK_WEBHOOK_SIGNING_SECRET` authenticates Zendesk -> `/webhooks/zendesk`.
  - Zendesk OAuth tokens authenticate `zendesk-mcp` -> `https://<subdomain>.zendesk.com`.
  - Per-subscription `whsec_` secrets authenticate `zendesk-mcp` -> ChatGPT callback URLs and are encrypted at rest with AES-256-GCM.

---

## 3. Configure Zendesk Admin Center Webhook

1. Open **Zendesk Admin Center → Apps and integrations → Webhooks → Create webhook**.
2. Choose **Subscribe to Zendesk events** (recommended native Event Webhooks).
3. Select the following Ticket Events:
   - `Ticket created` (`zen:event-type:ticket.created`)
   - `Comment added` (`zen:event-type:ticket.comment_added`)
   - `Status changed` (`zen:event-type:ticket.status_changed`)
   - `Agent assignment changed` (`zen:event-type:ticket.agent_assignment_changed`)
   - `Group assignment changed` (`zen:event-type:ticket.group_assignment_changed`)
   - `Priority changed` (`zen:event-type:ticket.priority_changed`)
4. Configure the webhook target:
   - **Endpoint URL**: `https://<your-https-host>/webhooks/zendesk` (for the iMac Tailscale Funnel setup: `https://williams-imac.tail5382bd.ts.net/webhooks/zendesk`).
   - **Request method**: `POST`
   - **Request format**: `JSON`
   - **Authentication**: **None** (rely on Zendesk's native HMAC-SHA256 signing secret below) — or optionally also add a **Bearer token** using a separate random `ZENDESK_WEBHOOK_BEARER_TOKEN` for defense-in-depth.
5. After creating the webhook, click **Reveal signing secret** in Zendesk Admin Center and copy it.

---

## 4. Configure `.env` Securely

Never commit secrets to Git. Store them in `.env` (`chmod 0600 .env`) or `~/.config/zendesk-mcp/.env` (`chmod 0600`).

Generate an optional explicit 32-byte encryption key for encrypting subscriber `whsec_` secrets at rest:

```sh
openssl rand -base64 32
```

Add the following to your private `.env`:

```ini
MCP_TRANSPORT=http
MCP_HTTP_HOST=127.0.0.1
MCP_HTTP_PORT=3849
MCP_HTTP_BEARER_TOKEN=<existing-random-token>

ZENDESK_ENABLE_EVENTS=true
ZENDESK_WEBHOOK_PATH=/webhooks/zendesk
ZENDESK_WEBHOOK_SIGNING_SECRET=<zendesk-webhook-signing-secret>
ZENDESK_EVENTS_SECRET_KEY=<32-byte-base64-key-from-openssl>

# Optional loop-prevention overrides
# ZENDESK_EVENTS_AGENT_USER_ID=123456789
# ZENDESK_EVENTS_IGNORED_ACTOR_IDS=
ZENDESK_EVENTS_IGNORED_TAGS=bugsy_ignore,mcp_ignore
```

### Storing or Rotating the Zendesk Webhook Signing Secret

Use the helper script (hidden prompt, never logged to shell history, updates an existing entry or appends if missing, atomic `0600` write, and reloads the HTTP LaunchAgent):

```sh
python3 scripts/set-webhook-secret.py
```

For zero-downtime secret rotation (keeps the previous primary secret as `<new>,<old>` while switching in Zendesk):

```sh
python3 scripts/set-webhook-secret.py --rotate
```

Once rotation is complete, run `python3 scripts/set-webhook-secret.py` again with only the new secret to remove the old one.

---

## 5. Build, Deploy, and Restart the Service

```sh
npm ci
npm run typecheck
npm test
```

On the macOS iMac host running the persistent HTTP LaunchAgent:

```sh
python3 scripts/install-http-server.py
```

Verify the service is running and exposing the webhook receiver:

```sh
curl -sS https://<your-https-host>/healthz
# Expected:
# {"status":"ok","service":"zendesk-mcp","events_enabled":true,"webhook_configured":true}
```

Check logs:

```sh
tail -f ~/Library/Logs/zendesk-mcp/http.stderr.log
```

Confirm outbound HTTPS connectivity from the host to public callback endpoints (required for callback verification and event delivery).

---

## 6. Connect & Rescan in ChatGPT / Bugsy Dot

1. Open your Zendesk MCP plugin configuration in ChatGPT and click **Rescan** so ChatGPT calls `initialize` + `events/list`.
2. Confirm the 5 Zendesk events (`ticket.created`, `ticket.client_replied`, `ticket.reopened`, `ticket.assignment_changed`, `ticket.priority_changed`) appear alongside the existing Zendesk tools.
3. In Bugsy (or a Cloud Work chat), instruct Bugsy to subscribe using server-side filters—for example:
   - *"Subscribe to `ticket.client_replied` and `ticket.reopened` for my assigned tickets (`assignee_ids: [<your_agent_id>]`) and summarize client updates."*
   - *"Subscribe to `ticket.assignment_changed` with `new_assignee_ids: [<your_agent_id>]` and `ticket.priority_changed` with `escalated_only: true`."*
4. Confirm in `http.stderr.log` that:
   - `MCP event subscription active` is logged after callback verification succeeds.
   - `subscriptions.json` is written inside `~/.config/zendesk-mcp/events-<subdomain>/` with `0600` permissions (no plaintext `whsec_` secrets).
5. Trigger a real or test ticket update in Zendesk and confirm `Delivered MCP event webhook` (`status: 200`) appears in the log.

---

## 7. Security, Loop Safety & Recovery Guarantees

- **Fail-closed webhook receiver**: If neither `ZENDESK_WEBHOOK_SIGNING_SECRET` nor `ZENDESK_WEBHOOK_BEARER_TOKEN` is configured, `/webhooks/zendesk` returns HTTP `503`.
- **Replay protection**: Rejects Zendesk webhooks with timestamps outside `±ZENDESK_WEBHOOK_MAX_SKEW_MS` (default 5 minutes).
- **SSRF & DNS rebinding protection**: Outbound callback verification and event deliveries require HTTPS, validate all DNS-resolved IPs are globally routable public unicast addresses at connection time, connect directly to the validated IP while preserving TLS SNI verification, and block all HTTP redirects.
- **Precision self-write loop suppression**: MCP writes (`zendesk_reply_ticket`, `zendesk_update_ticket_fields`) record a short suppression entry (`ZENDESK_EVENTS_SELF_WRITE_WINDOW_MS`, default 60s) to suppress self-echoes and Zendesk trigger/rule feedback loops. Verified end-user actions (`ticket.client_replied` with `is_staff: false` and `ticket.reopened` with an end-user actor) are **never** suppressed by a ticket-wide self-write window, so legitimate customer replies or reopens arriving seconds after Bugsy updates the same ticket are always delivered.
- **Untrusted client content handling**: Every event `data` payload carries factual provenance metadata (`content_trust: "untrusted_external_data"` and `untrusted_fields` listing all user-supplied fields such as `subject`, `author_name`, `excerpt`, and `tags`) with zero embedded model instructions. Client text is HTML-stripped, bounded in length, and stripped of ASCII control characters and Unicode bidi/spoofing overrides.
- **Durable retries & restart recovery**:
  - Outbound deliveries are atomically persisted to `pending-deliveries.json` (`0600`) **before** attempt 1 and updated after each retryable failure (`408`/`429`/`5xx`/network errors). If the server restarts mid-backoff, `McpEventsService.initialize()` automatically resumes all persisted pending deliveries while preserving the exact `eventId` and re-signing with a fresh `webhook-timestamp`.
  - `410 Gone` stops retries and automatically removes the subscription; `413 Payload Too Large` is never retried. Secret rotation dual-signs with `v1,<new> v1,<old>` for 10 minutes.
  - **Recovery limitations**: Because `cursor: null` is returned (no historical replay log), events that Zendesk fails to deliver while the host/Funnel is completely offline depend on Zendesk's own webhook retry schedule (~3 attempts over several minutes). Once Zendesk exhausts retries during an extended host outage, missed events are not replayed automatically via MCP Events; Bugsy can reconcile using `zendesk_search_tickets` / `zendesk_list_ticket_comments`.
- **Secret redaction**: `whsec_*`, Zendesk webhook secrets, `MCP_HTTP_BEARER_TOKEN`, and OAuth tokens are redacted from stderr logs and error outputs.
