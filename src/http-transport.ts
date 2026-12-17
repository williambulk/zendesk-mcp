import crypto from "node:crypto";
import http from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ZendeskMcpConfig } from "./config.js";
import { ConfigurationError } from "./errors.js";
import { deriveDefaultPrincipal, McpEventsService } from "./events/service.js";
import { SafeLogger } from "./logger.js";
import { createZendeskMcpServer } from "./server.js";
import { ZendeskApiClient } from "./zendesk-client.js";

const MAX_WEBHOOK_BODY_BYTES = 1024 * 1024; // 1 MiB ceiling on incoming Zendesk webhooks

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request payload exceeds maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

async function readRawBody(
  req: http.IncomingMessage,
  maxBytes: number
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.pause();
        reject(new PayloadTooLargeError());
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function timingSafeEqualToken(candidate: string, expectedToken: string): boolean {
  const bufA = Buffer.from(candidate, "utf8");
  const bufB = Buffer.from(expectedToken, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyBearerHeader(
  authHeader: string | undefined,
  expectedToken: string
): boolean {
  if (!authHeader) return false;
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!match) return false;
  return timingSafeEqualToken(match[1].trim(), expectedToken);
}

function verifyPathToken(pathname: string, expectedToken: string): boolean {
  if (!pathname.startsWith("/mcp/")) return false;
  const rawSegment = pathname.slice("/mcp/".length).replace(/\/+$/, "");
  if (!rawSegment || rawSegment.includes("/")) return false;
  try {
    const decoded = decodeURIComponent(rawSegment);
    return timingSafeEqualToken(decoded, expectedToken);
  } catch {
    return false;
  }
}

export async function startStreamableHttpServer(options: {
  config: ZendeskMcpConfig;
  client: ZendeskApiClient;
  logger: SafeLogger;
  knownSecrets: () => readonly (string | undefined)[];
  eventsService?: McpEventsService;
}): Promise<http.Server> {
  const { config, client, logger, knownSecrets } = options;

  if (!config.httpBearerToken || config.httpBearerToken.length < 16) {
    throw new ConfigurationError(
      "MCP_HTTP_BEARER_TOKEN (minimum 16 characters) is required for Streamable HTTP transport."
    );
  }
  const expectedBearer = config.httpBearerToken;
  const principal = deriveDefaultPrincipal(config);

  const ownsEventsService = config.enableEvents && !options.eventsService;
  const eventsService = config.enableEvents
    ? options.eventsService ??
      new McpEventsService({
        config,
        client,
        logger,
      })
    : undefined;

  if (eventsService) {
    await eventsService.initialize();
  }

  const allKnownSecrets = (): readonly (string | undefined)[] => [
    ...knownSecrets(),
    ...(eventsService ? eventsService.getKnownSecrets() : []),
  ];

  const webhookPath = config.zendeskWebhookPath;

  const httpServer = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(
        req.url ?? "/",
        `http://${config.httpHost}:${config.httpPort}`
      );

      if (reqUrl.pathname === "/healthz" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: "ok",
            service: "zendesk-mcp",
            events_enabled: config.enableEvents,
            webhook_configured:
              config.zendeskWebhookSigningSecrets.length > 0 ||
              Boolean(config.zendeskWebhookBearerToken),
          })
        );
        return;
      }

      // Authenticated Zendesk Webhook Receiver (distinct credential boundary from MCP_HTTP_BEARER_TOKEN)
      const normalizedPathname =
        reqUrl.pathname.length > 1
          ? reqUrl.pathname.replace(/\/+$/, "")
          : reqUrl.pathname;

      if (eventsService && normalizedPathname === webhookPath) {
        if (req.method !== "POST") {
          res.writeHead(405, {
            "Content-Type": "application/json",
            Allow: "POST",
          });
          res.end(
            JSON.stringify({
              error: "Method Not Allowed. Send signed POST requests from Zendesk.",
            })
          );
          return;
        }

        let rawBody: Buffer;
        try {
          rawBody = await readRawBody(req, MAX_WEBHOOK_BODY_BYTES);
        } catch (err) {
          if (err instanceof PayloadTooLargeError) {
            res.writeHead(413, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                error: "Webhook payload exceeds 1 MiB limit.",
              })
            );
            return;
          }
          throw err;
        }

        const result = await eventsService.ingestZendeskWebhook({
          rawBody,
          headers: req.headers,
        });
        res.writeHead(result.status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(result.body));
        return;
      }

      const isExactMcpPath =
        reqUrl.pathname === "/mcp" || reqUrl.pathname === "/mcp/";
      const isSecretMcpPath = reqUrl.pathname.startsWith("/mcp/");

      if (!isExactMcpPath && !isSecretMcpPath) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not Found. Use /mcp endpoint." }));
        return;
      }

      // Enforce agent-to-MCP authentication boundary (distinct from Zendesk OAuth)
      const authorizedByHeader = verifyBearerHeader(
        req.headers.authorization,
        expectedBearer
      );
      const authorizedByPath = verifyPathToken(reqUrl.pathname, expectedBearer);

      if (!authorizedByHeader && !authorizedByPath) {
        res.writeHead(401, {
          "Content-Type": "application/json",
          "WWW-Authenticate": 'Bearer realm="zendesk-mcp"',
        });
        res.end(
          JSON.stringify({
            error: "Unauthorized. Valid MCP_HTTP_BEARER_TOKEN is required.",
          })
        );
        return;
      }

      // Normalize URL to /mcp so the downstream transport never sees or logs the path secret
      req.url = `/mcp${reqUrl.search}`;

      const mcpServer = createZendeskMcpServer({
        config,
        client,
        logger,
        knownSecrets: allKnownSecrets,
        eventsService,
        principal,
      });

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });

      res.on("close", () => {
        void transport.close();
        void mcpServer.close();
      });

      await mcpServer.connect(transport);
      await transport.handleRequest(req, res);
    } catch (err) {
      logger.error("Unhandled error in Streamable HTTP handler", {
        error: err instanceof Error ? err.message : String(err),
      });
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Internal Server Error" }));
      }
    }
  });

  if (ownsEventsService && eventsService) {
    httpServer.on("close", () => {
      eventsService.close();
    });
  }

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(config.httpPort, config.httpHost, () => {
      httpServer.removeListener("error", reject);
      resolve();
    });
  });

  logger.info("Zendesk MCP Streamable HTTP server listening", {
    endpoint: `http://${config.httpHost}:${config.httpPort}/mcp`,
    webhook_endpoint: config.enableEvents
      ? `http://${config.httpHost}:${config.httpPort}${webhookPath}`
      : undefined,
    events_enabled: config.enableEvents,
    tenant: config.subdomain,
  });

  return httpServer;
}
