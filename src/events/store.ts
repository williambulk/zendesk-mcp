import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  PendingDeliveryRecord,
  SelfWriteRecord,
  StoredSubscription,
  VerifiedCallbackRecord,
  ZendeskTicketEventName,
} from "./types.js";

const SUBSCRIPTIONS_FILE = "subscriptions.json";
const VERIFIED_CALLBACKS_FILE = "verified-callbacks.json";
const DEDUP_FILE = "dedup.json";
const PENDING_DELIVERIES_FILE = "pending-deliveries.json";
const MASTER_KEY_FILE = "master.key";
const MAX_PENDING_DELIVERIES = 2_000;
const PENDING_DELIVERY_TTL_MS = 24 * 60 * 60 * 1000;

interface EncryptedBlob {
  v: 1;
  iv: string; // base64 12 bytes
  tag: string; // base64 16 bytes
  ct: string; // base64 ciphertext
}

interface PersistedSubscriptionRecord {
  id: string;
  principal: string;
  name: StoredSubscription["name"];
  arguments: Record<string, unknown>;
  canonicalArguments: string;
  delivery: {
    mode: "webhook";
    url: string;
    secretEnc: EncryptedBlob;
    previousSecretEnc?: EncryptedBlob;
    previousSecretExpiresAt?: string;
  };
  createdAt: string;
  updatedAt: string;
  refreshBefore: string | null;
}

interface SubscriptionsFileShape {
  version: 1;
  subdomain: string;
  subscriptions: PersistedSubscriptionRecord[];
}

interface VerifiedCallbacksFileShape {
  version: 1;
  records: VerifiedCallbackRecord[];
}

interface DedupFileShape {
  version: 1;
  entries: Record<string, number>;
}

interface PendingDeliveriesFileShape {
  version: 1;
  deliveries: PendingDeliveryRecord[];
}

async function ensurePrivateDir(dirPath: string): Promise<void> {
  await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });
  try {
    await fs.promises.chmod(dirPath, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod
  }
}

async function writeFileAtomically(filePath: string, content: string): Promise<void> {
  const dir = path.dirname(filePath);
  await ensurePrivateDir(dir);
  const tmpName = `.${path.basename(filePath)}.tmp.${process.pid}.${crypto
    .randomBytes(6)
    .toString("hex")}`;
  const tmpPath = path.join(dir, tmpName);
  const handle = await fs.promises.open(tmpPath, "w", 0o600);
  try {
    await handle.writeFile(content, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await fs.promises.chmod(tmpPath, 0o600);
  } catch {
    // Ignore
  }
  await fs.promises.rename(tmpPath, filePath);
}

function parseMasterKeyInput(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  const b64 = Buffer.from(trimmed, "base64");
  if (b64.length === 32 && b64.toString("base64") === trimmed) {
    return b64;
  }
  // Derive deterministic 32-byte key from configured passphrase via domain-separated SHA-256
  return crypto
    .createHash("sha256")
    .update(`zendesk-mcp-events-key-v1:${trimmed}`, "utf8")
    .digest();
}

function encryptSecret(plaintext: string, key: Buffer): EncryptedBlob {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ct: ct.toString("base64"),
  };
}

function decryptSecret(blob: EncryptedBlob, key: Buffer): string {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(blob.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
  const pt = Buffer.concat([
    decipher.update(Buffer.from(blob.ct, "base64")),
    decipher.final(),
  ]);
  return pt.toString("utf8");
}

export interface PersistentEventsStoreOptions {
  storageDir: string;
  subdomain: string;
  secretEncryptionKey?: string;
  dedupTtlMs?: number;
  dedupMaxEntries?: number;
  selfWriteWindowMs?: number;
}

/**
 * Durable, atomic, encrypted-at-rest local store for MCP Event subscriptions,
 * callback verification cache, event deduplication, and self-write loop tracking.
 */
export class PersistentEventsStore {
  private readonly storageDir: string;
  private readonly subdomain: string;
  private readonly configuredKey?: string;
  private readonly dedupTtlMs: number;
  private readonly dedupMaxEntries: number;
  private readonly selfWriteWindowMs: number;

  private masterKey: Buffer | null = null;
  private loaded = false;
  private writeChain: Promise<void> = Promise.resolve();

  private readonly subscriptions = new Map<string, StoredSubscription>();
  private readonly verifiedCallbacks = new Map<string, VerifiedCallbackRecord>();
  private readonly dedupEntries = new Map<string, number>();
  private readonly pendingDeliveries = new Map<string, PendingDeliveryRecord>();
  private readonly selfWrites: SelfWriteRecord[] = [];
  private readonly createdSequences = new Map<string, number>();

  constructor(options: PersistentEventsStoreOptions) {
    this.storageDir = options.storageDir;
    this.subdomain = options.subdomain;
    this.configuredKey = options.secretEncryptionKey;
    this.dedupTtlMs = options.dedupTtlMs ?? 24 * 60 * 60 * 1000;
    this.dedupMaxEntries = options.dedupMaxEntries ?? 10_000;
    this.selfWriteWindowMs = options.selfWriteWindowMs ?? 60_000;
  }

  private async enqueueWrite<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.writeChain.then(fn, fn);
    this.writeChain = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private async ensureMasterKey(): Promise<Buffer> {
    if (this.masterKey) return this.masterKey;
    if (this.configuredKey && this.configuredKey.trim().length > 0) {
      this.masterKey = parseMasterKeyInput(this.configuredKey);
      return this.masterKey;
    }

    await ensurePrivateDir(this.storageDir);
    const keyPath = path.join(this.storageDir, MASTER_KEY_FILE);
    try {
      const existing = (await fs.promises.readFile(keyPath, "utf8")).trim();
      const buf = Buffer.from(existing, "base64");
      if (buf.length === 32) {
        this.masterKey = buf;
        return this.masterKey;
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    const generated = crypto.randomBytes(32);
    await writeFileAtomically(keyPath, generated.toString("base64") + "\n");
    this.masterKey = generated;
    return this.masterKey;
  }

  public async load(): Promise<void> {
    if (this.loaded) return;
    await this.enqueueWrite(async () => {
      if (this.loaded) return;
      const key = await this.ensureMasterKey();

      // Load subscriptions
      const subPath = path.join(this.storageDir, SUBSCRIPTIONS_FILE);
      try {
        const raw = await fs.promises.readFile(subPath, "utf8");
        const parsed = JSON.parse(raw) as SubscriptionsFileShape;
        if (parsed && parsed.version === 1 && Array.isArray(parsed.subscriptions)) {
          for (const rec of parsed.subscriptions) {
            try {
              const secret = decryptSecret(rec.delivery.secretEnc, key);
              const previousSecret = rec.delivery.previousSecretEnc
                ? decryptSecret(rec.delivery.previousSecretEnc, key)
                : undefined;
              this.subscriptions.set(rec.id, {
                id: rec.id,
                principal: rec.principal,
                name: rec.name,
                arguments: rec.arguments,
                canonicalArguments: rec.canonicalArguments,
                delivery: {
                  mode: "webhook",
                  url: rec.delivery.url,
                  secret,
                  ...(previousSecret ? { previousSecret } : {}),
                  ...(rec.delivery.previousSecretExpiresAt
                    ? { previousSecretExpiresAt: rec.delivery.previousSecretExpiresAt }
                    : {}),
                },
                createdAt: rec.createdAt,
                updatedAt: rec.updatedAt,
                refreshBefore: rec.refreshBefore,
              });
            } catch {
              // Skip unreadable/corrupted record rather than crashing all subscriptions
            }
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }

      // Load verified callback cache
      const verifiedPath = path.join(this.storageDir, VERIFIED_CALLBACKS_FILE);
      try {
        const raw = await fs.promises.readFile(verifiedPath, "utf8");
        const parsed = JSON.parse(raw) as VerifiedCallbacksFileShape;
        const now = Date.now();
        if (parsed && parsed.version === 1 && Array.isArray(parsed.records)) {
          for (const r of parsed.records) {
            if (Date.parse(r.expiresAt) > now) {
              this.verifiedCallbacks.set(this.verifiedKey(r.principal, r.url), r);
            }
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }

      // Load dedup entries
      const dedupPath = path.join(this.storageDir, DEDUP_FILE);
      try {
        const raw = await fs.promises.readFile(dedupPath, "utf8");
        const parsed = JSON.parse(raw) as DedupFileShape;
        const cutoff = Date.now() - this.dedupTtlMs;
        if (parsed && parsed.version === 1 && parsed.entries && typeof parsed.entries === "object") {
          for (const [k, ts] of Object.entries(parsed.entries)) {
            if (typeof ts === "number" && ts >= cutoff) {
              this.dedupEntries.set(k, ts);
            }
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }

      // Load pending deliveries for restart recovery
      const pendingPath = path.join(this.storageDir, PENDING_DELIVERIES_FILE);
      try {
        const raw = await fs.promises.readFile(pendingPath, "utf8");
        const parsed = JSON.parse(raw) as PendingDeliveriesFileShape;
        const cutoff = Date.now() - PENDING_DELIVERY_TTL_MS;
        if (parsed && parsed.version === 1 && Array.isArray(parsed.deliveries)) {
          for (const item of parsed.deliveries) {
            if (
              item &&
              typeof item.deliveryId === "string" &&
              typeof item.subscriptionId === "string" &&
              Date.parse(item.createdAt) >= cutoff
            ) {
              this.pendingDeliveries.set(item.deliveryId, item);
            }
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }

      this.loaded = true;
    });
  }

  private async persistSubscriptionsLocked(): Promise<void> {
    const key = await this.ensureMasterKey();
    const records: PersistedSubscriptionRecord[] = [];
    for (const sub of this.subscriptions.values()) {
      records.push({
        id: sub.id,
        principal: sub.principal,
        name: sub.name,
        arguments: sub.arguments,
        canonicalArguments: sub.canonicalArguments,
        delivery: {
          mode: "webhook",
          url: sub.delivery.url,
          secretEnc: encryptSecret(sub.delivery.secret, key),
          ...(sub.delivery.previousSecret
            ? { previousSecretEnc: encryptSecret(sub.delivery.previousSecret, key) }
            : {}),
          ...(sub.delivery.previousSecretExpiresAt
            ? { previousSecretExpiresAt: sub.delivery.previousSecretExpiresAt }
            : {}),
        },
        createdAt: sub.createdAt,
        updatedAt: sub.updatedAt,
        refreshBefore: sub.refreshBefore,
      });
    }
    const payload: SubscriptionsFileShape = {
      version: 1,
      subdomain: this.subdomain,
      subscriptions: records,
    };
    await writeFileAtomically(
      path.join(this.storageDir, SUBSCRIPTIONS_FILE),
      JSON.stringify(payload, null, 2) + "\n"
    );
  }

  private async persistVerifiedCallbacksLocked(): Promise<void> {
    const now = Date.now();
    for (const [k, r] of this.verifiedCallbacks.entries()) {
      if (Date.parse(r.expiresAt) <= now) {
        this.verifiedCallbacks.delete(k);
      }
    }
    const payload: VerifiedCallbacksFileShape = {
      version: 1,
      records: Array.from(this.verifiedCallbacks.values()),
    };
    await writeFileAtomically(
      path.join(this.storageDir, VERIFIED_CALLBACKS_FILE),
      JSON.stringify(payload, null, 2) + "\n"
    );
  }

  private async persistDedupLocked(): Promise<void> {
    this.pruneDedup(Date.now());
    const entries: Record<string, number> = {};
    for (const [k, ts] of this.dedupEntries.entries()) {
      entries[k] = ts;
    }
    const payload: DedupFileShape = {
      version: 1,
      entries,
    };
    await writeFileAtomically(
      path.join(this.storageDir, DEDUP_FILE),
      JSON.stringify(payload) + "\n"
    );
  }

  private async persistPendingDeliveriesLocked(): Promise<void> {
    const cutoff = Date.now() - PENDING_DELIVERY_TTL_MS;
    for (const [id, rec] of this.pendingDeliveries.entries()) {
      if (Date.parse(rec.createdAt) < cutoff) {
        this.pendingDeliveries.delete(id);
      }
    }
    if (this.pendingDeliveries.size > MAX_PENDING_DELIVERIES) {
      const sorted = Array.from(this.pendingDeliveries.values()).sort(
        (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt)
      );
      const excess = this.pendingDeliveries.size - MAX_PENDING_DELIVERIES;
      for (let i = 0; i < excess; i++) {
        this.pendingDeliveries.delete(sorted[i].deliveryId);
      }
    }
    const payload: PendingDeliveriesFileShape = {
      version: 1,
      deliveries: Array.from(this.pendingDeliveries.values()),
    };
    await writeFileAtomically(
      path.join(this.storageDir, PENDING_DELIVERIES_FILE),
      JSON.stringify(payload) + "\n"
    );
  }

  public async listPendingDeliveries(): Promise<PendingDeliveryRecord[]> {
    await this.load();
    return Array.from(this.pendingDeliveries.values());
  }

  public async upsertPendingDelivery(record: PendingDeliveryRecord): Promise<void> {
    await this.load();
    await this.enqueueWrite(async () => {
      this.pendingDeliveries.set(record.deliveryId, record);
      await this.persistPendingDeliveriesLocked();
    });
  }

  public async removePendingDelivery(deliveryId: string): Promise<void> {
    await this.load();
    await this.enqueueWrite(async () => {
      if (this.pendingDeliveries.delete(deliveryId)) {
        await this.persistPendingDeliveriesLocked();
      }
    });
  }

  private verifiedKey(principal: string, url: string): string {
    return `${principal}\n${url}`;
  }

  public async getSubscription(id: string): Promise<StoredSubscription | undefined> {
    await this.load();
    return this.subscriptions.get(id);
  }

  public async listActiveSubscriptions(nowMs = Date.now()): Promise<StoredSubscription[]> {
    await this.load();
    const active: StoredSubscription[] = [];
    const expiredIds: string[] = [];

    for (const sub of this.subscriptions.values()) {
      if (sub.refreshBefore !== null && Date.parse(sub.refreshBefore) <= nowMs) {
        expiredIds.push(sub.id);
      } else {
        active.push(sub);
      }
    }

    if (expiredIds.length > 0) {
      await this.enqueueWrite(async () => {
        let changed = false;
        for (const id of expiredIds) {
          const cur = this.subscriptions.get(id);
          if (cur && cur.refreshBefore !== null && Date.parse(cur.refreshBefore) <= nowMs) {
            this.subscriptions.delete(id);
            changed = true;
          }
        }
        if (changed) {
          await this.persistSubscriptionsLocked();
        }
      });
    }

    return active;
  }

  public async upsertSubscription(sub: StoredSubscription): Promise<void> {
    await this.load();
    await this.enqueueWrite(async () => {
      this.subscriptions.set(sub.id, sub);
      await this.persistSubscriptionsLocked();
    });
  }

  public async deleteSubscription(id: string): Promise<boolean> {
    await this.load();
    return this.enqueueWrite(async () => {
      const deleted = this.subscriptions.delete(id);
      if (deleted) {
        await this.persistSubscriptionsLocked();
      }
      return deleted;
    });
  }

  public async isCallbackVerified(
    principal: string,
    url: string,
    nowMs = Date.now()
  ): Promise<boolean> {
    await this.load();
    const record = this.verifiedCallbacks.get(this.verifiedKey(principal, url));
    if (!record) return false;
    return Date.parse(record.expiresAt) > nowMs;
  }

  public async markCallbackVerified(
    principal: string,
    url: string,
    ttlMs: number,
    nowMs = Date.now()
  ): Promise<void> {
    await this.load();
    await this.enqueueWrite(async () => {
      const record: VerifiedCallbackRecord = {
        principal,
        url,
        verifiedAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttlMs).toISOString(),
      };
      this.verifiedCallbacks.set(this.verifiedKey(principal, url), record);
      await this.persistVerifiedCallbacksLocked();
    });
  }

  private pruneDedup(nowMs: number): void {
    const cutoff = nowMs - this.dedupTtlMs;
    for (const [k, ts] of this.dedupEntries.entries()) {
      if (ts < cutoff) {
        this.dedupEntries.delete(k);
      }
    }
    if (this.dedupEntries.size > this.dedupMaxEntries) {
      const sorted = Array.from(this.dedupEntries.entries()).sort(
        (a, b) => a[1] - b[1]
      );
      const toRemove = this.dedupEntries.size - this.dedupMaxEntries;
      for (let i = 0; i < toRemove; i++) {
        this.dedupEntries.delete(sorted[i][0]);
      }
    }
  }

  /**
   * Checks if any of the given deduplication keys has been seen within the dedup TTL.
   * If none have been seen, atomically records all keys and returns false (not a duplicate).
   * Returns true if duplicate.
   */
  public async checkAndRecordDedupKeys(
    keys: readonly string[],
    nowMs = Date.now()
  ): Promise<boolean> {
    await this.load();
    const validKeys = keys.filter((k) => k.trim().length > 0);
    if (validKeys.length === 0) return false;

    return this.enqueueWrite(async () => {
      this.pruneDedup(nowMs);
      for (const k of validKeys) {
        const seenAt = this.dedupEntries.get(k);
        if (seenAt !== undefined && nowMs - seenAt <= this.dedupTtlMs) {
          return true;
        }
      }
      for (const k of validKeys) {
        this.dedupEntries.set(k, nowMs);
      }
      await this.persistDedupLocked();
      return false;
    });
  }

  public recordSelfWrite(record: SelfWriteRecord): void {
    const now = record.timestampMs || Date.now();
    this.pruneSelfWrites(now);
    this.selfWrites.push({ ...record, timestampMs: now });
  }

  private pruneSelfWrites(nowMs: number): void {
    const cutoff = nowMs - this.selfWriteWindowMs;
    while (this.selfWrites.length > 0 && this.selfWrites[0].timestampMs < cutoff) {
      this.selfWrites.shift();
    }
  }

  /**
   * Returns true ONLY if an incoming webhook update is a self-triggered echo or automation loop
   * from a recent write issued by this MCP server.
   *
   * Critically: verified end-user actions (such as a client reply or client reopen arriving
   * seconds after Bugsy updates the same ticket) are NEVER suppressed unless an explicit
   * commentId matches a comment written by this server.
   */
  public matchesRecentSelfWrite(options: {
    ticketId: number;
    eventType: ZendeskTicketEventName;
    commentId?: string | number | null;
    actorId?: number | null;
    isVerifiedEndUser?: boolean;
    viaChannel?: string | null;
    updatedAt?: string | null;
    changedFields?: readonly string[];
    nowMs?: number;
  }): boolean {
    const nowMs = options.nowMs ?? Date.now();
    this.pruneSelfWrites(nowMs);

    // Our MCP server never creates tickets; a self-write cannot cause ticket.created.
    if (options.eventType === "ticket.created") {
      return false;
    }

    const normalizedChannel = options.viaChannel?.trim().toLowerCase() ?? null;
    const isAutomationChannel =
      normalizedChannel === "rule" ||
      normalizedChannel === "automation" ||
      normalizedChannel === "trigger" ||
      normalizedChannel === "system";

    for (const w of this.selfWrites) {
      if (w.ticketId !== options.ticketId) continue;
      if (nowMs - w.timestampMs > this.selfWriteWindowMs) continue;

      // Exact comment match always indicates our own comment echo
      if (
        options.commentId !== undefined &&
        options.commentId !== null &&
        w.commentId !== undefined &&
        String(w.commentId) === String(options.commentId)
      ) {
        return true;
      }

      // NEVER suppress a verified end-user reply or reopen arriving during the window
      if (options.isVerifiedEndUser) {
        continue;
      }

      // Explicit self-actor match
      if (
        options.actorId !== undefined &&
        options.actorId !== null &&
        w.actorId !== undefined &&
        w.actorId === options.actorId
      ) {
        return true;
      }

      // Field overlap check for field/status mutations (priority, assignee, group, status)
      const fieldsOverlap =
        Array.isArray(options.changedFields) &&
        options.changedFields.length > 0 &&
        Array.isArray(w.fieldsChanged) &&
        options.changedFields.some((f) => w.fieldsChanged!.includes(f));

      // Exact updated_at match within 2s of our write's returned updated_stamp
      const exactStampMatch =
        Boolean(options.updatedAt && w.updatedStamp) &&
        Math.abs(Date.parse(options.updatedAt!) - Date.parse(w.updatedStamp!)) <=
          2_000;

      if (exactStampMatch && (fieldsOverlap || w.action === "reply")) {
        return true;
      }

      // Zendesk trigger/automation rule firing immediately after our MCP write
      if (isAutomationChannel || options.actorId === null) {
        return true;
      }

      // Non-end-user echo on the exact field this MCP server just updated within the window
      if (fieldsOverlap) {
        return true;
      }
    }
    return false;
  }

  /**
   * Tracks ticket creation sequence IDs so that Zendesk's simultaneous
   * `ticket.created` + `ticket.comment_added` pair does not emit a duplicate `ticket.client_replied`.
   */
  public recordTicketCreationSequence(
    ticketId: number,
    sequenceId: string | null,
    nowMs = Date.now()
  ): void {
    const cutoff = nowMs - 10 * 60 * 1000;
    for (const [k, ts] of this.createdSequences.entries()) {
      if (ts < cutoff) this.createdSequences.delete(k);
    }
    this.createdSequences.set(`ticket:${ticketId}`, nowMs);
    if (sequenceId) {
      this.createdSequences.set(`seq:${ticketId}:${sequenceId}`, nowMs);
    }
  }

  public isInitialCreationComment(options: {
    ticketId: number;
    sequenceId: string | null;
    createdAt?: string | null;
    updatedAt?: string | null;
    nowMs?: number;
  }): boolean {
    const nowMs = options.nowMs ?? Date.now();
    if (options.sequenceId) {
      const seen = this.createdSequences.get(
        `seq:${options.ticketId}:${options.sequenceId}`
      );
      if (seen !== undefined && nowMs - seen <= 10 * 60 * 1000) {
        return true;
      }
    }
    // Also detect initial comment when created_at === updated_at within 1s
    if (options.createdAt && options.updatedAt) {
      const c = Date.parse(options.createdAt);
      const u = Date.parse(options.updatedAt);
      if (Number.isFinite(c) && Number.isFinite(u) && Math.abs(u - c) <= 1000) {
        return true;
      }
    }
    return false;
  }

  public getKnownSigningSecrets(): string[] {
    const secrets: string[] = [];
    for (const sub of this.subscriptions.values()) {
      if (sub.delivery.secret) secrets.push(sub.delivery.secret);
      if (sub.delivery.previousSecret) secrets.push(sub.delivery.previousSecret);
    }
    return secrets;
  }
}
