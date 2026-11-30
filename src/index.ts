import { createHash } from "node:crypto";
import { appendFile } from "node:fs/promises";

export interface AuthRequestContext { headers?: Headers | Record<string, string | undefined>; ip?: string | null; clientId?: string | null; }
export interface AuditRecord { client_key: string; tool_name: string; timestamp: string; ip: string | null; success: boolean; error: string | null; }
export interface BastionOptions {
  apiKeys?: string[];
  rateLimit?: number;
  rateWindowMs?: number;
  auditFile?: string;
  auditLogger?: (record: AuditRecord) => void | Promise<void>;
  oauth?: { tokenUrl: string; clientId?: string; clientSecret?: string; timeoutMs?: number };
}
export type AuthHandler<A = unknown, R = unknown, C extends AuthRequestContext = AuthRequestContext> = (args: A, context?: C) => R | Promise<R>;
const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
function getHeader(headers: AuthRequestContext["headers"], name: string): string | undefined {
  if (!headers) return undefined;
  if (headers instanceof Headers) return headers.get(name) ?? undefined;
  const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase());
  return key ? headers[key] : undefined;
}
export class MCPAuthError extends Error {
  constructor(message: string, public readonly status = 401, public readonly retryAfter?: number) {
    super(message); this.name = "MCPAuthError";
  }
}
export class SlidingWindowRateLimiter {
  private readonly events = new Map<string, number[]>();
  constructor(readonly limit = 60, readonly windowMs = 60_000) {
    if (!Number.isInteger(limit) || limit < 1 || !(windowMs > 0)) throw new RangeError("Invalid rate limit configuration");
  }
  consume(identity: string, now = Date.now()): { allowed: boolean; retryAfterMs: number } {
    const cutoff = now - this.windowMs;
    const events = (this.events.get(identity) ?? []).filter(t => t > cutoff);
    if (events.length >= this.limit) {
      this.events.set(identity, events);
      return { allowed: false, retryAfterMs: Math.max(0, this.windowMs - (now - events[0]!)) };
    }
    events.push(now); this.events.set(identity, events);
    return { allowed: true, retryAfterMs: 0 };
  }
  reset(identity?: string): void { if (identity === undefined) this.events.clear(); else this.events.delete(identity); }
}
export class AuditLogger {
  constructor(private readonly path?: string, private readonly sink: (record: AuditRecord) => void | Promise<void> = r => console.info(JSON.stringify(r))) {}
  async log(token: string | null, toolName: string, ip: string | null, success: boolean, error: string | null = null): Promise<AuditRecord> {
    const record: AuditRecord = { client_key: token ? sha256(token).slice(0, 8) : "anonymous", tool_name: toolName, timestamp: new Date().toISOString(), ip, success, error };
    const line = JSON.stringify(record);
    if (this.path) await appendFile(this.path, line + "\n", { encoding: "utf8", mode: 0o600 });
    await this.sink(record);
    return record;
  }
}
export class MCPBastion {
  readonly limiter: SlidingWindowRateLimiter;
  readonly audit: AuditLogger;
  constructor(private readonly options: BastionOptions = {}) {
    this.limiter = new SlidingWindowRateLimiter(options.rateLimit ?? 60, options.rateWindowMs ?? 60_000);
    this.audit = new AuditLogger(options.auditFile, options.auditLogger);
  }
  static fromEnv(): MCPBastion {
    const keys = (process.env.MCP_AUTH_KEYS ?? "").split(",").map(k => k.trim()).filter(Boolean);
    return new MCPBastion({
      apiKeys: keys,
      rateLimit: Number(process.env.MCP_AUTH_RATE_LIMIT ?? 60),
      rateWindowMs: Number(process.env.MCP_AUTH_RATE_WINDOW ?? 60) * 1000,
      auditFile: process.env.MCP_AUTH_AUDIT_FILE,
      oauth: process.env.MCP_AUTH_OAUTH_TOKEN_URL ? {
        tokenUrl: process.env.MCP_AUTH_OAUTH_TOKEN_URL,
        clientId: process.env.MCP_AUTH_OAUTH_CLIENT_ID,
        clientSecret: process.env.MCP_AUTH_OAUTH_CLIENT_SECRET
      } : undefined
    });
  }
  async authenticate(headers: AuthRequestContext["headers"]): Promise<string> {
    const value = getHeader(headers, "authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(value.trim());
    if (!match?.[1]) throw new MCPAuthError("Unauthorized: provide Authorization: Bearer <token>.");
    const token = match[1].trim();
    const keys = this.options.apiKeys ?? [];
    let valid = keys.some(key => key.length === token.length && timingSafeEqual(key, token));
    if (!valid && this.options.oauth) valid = await this.validateOAuth(token);
    if (!valid) throw new MCPAuthError("Unauthorized: invalid or unknown bearer token.");
    return token;
  }
  async authorize(headers: AuthRequestContext["headers"], toolName = "unknown", ip: string | null = null): Promise<{ identity: string; token: string }> {
    let token: string;
    try { token = await this.authenticate(headers); }
    catch (error) { await this.audit.log(null, toolName, ip, false, "invalid_or_missing_bearer_token"); throw error; }
    const identity = sha256(token);
    const rate = this.limiter.consume(identity);
    if (!rate.allowed) {
      const retryAfter = Math.max(1, Math.ceil(rate.retryAfterMs / 1000));
      await this.audit.log(token, toolName, ip, false, "rate_limit_exceeded");
      throw new MCPAuthError(`Rate limit exceeded. Retry-After: ${retryAfter} seconds.`, 429, retryAfter);
    }
    return { identity, token };
  }
  wrapToolHandler<A, R, C extends AuthRequestContext = AuthRequestContext>(
    handler: AuthHandler<A, R, C>,
    toolName: string | ((args: A, context?: C) => string) = "unknown"
  ): AuthHandler<A, R, C> {
    return async (args, context) => {
      const name = typeof toolName === "function" ? toolName(args, context) : toolName;
      const ip = context?.ip ?? null;
      const { token } = await this.authorize(context?.headers, name, ip);
      try {
        const result = await handler(args, context);
        await this.audit.log(token, name, ip, true);
        return result as R;
      } catch (error) {
        await this.audit.log(token, name, ip, false, error instanceof Error ? error.name : "tool_error");
        throw error;
      }
    };
  }
  private async validateOAuth(token: string): Promise<boolean> {
    const oauth = this.options.oauth!;
    const url = new URL(oauth.tokenUrl);
    if (url.protocol !== "https:" && !(url.hostname === "localhost" && url.protocol === "http:")) throw new Error("OAuth introspection URL must use HTTPS (HTTP only on localhost).");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), oauth.timeoutMs ?? 5000);
    try {
      const headers = new Headers({ "content-type": "application/x-www-form-urlencoded" });
      if (oauth.clientId !== undefined) headers.set("authorization", "Basic " + Buffer.from(`${oauth.clientId}:${oauth.clientSecret ?? ""}`).toString("base64"));
      const response = await fetch(url, { method: "POST", headers, body: new URLSearchParams({ token }), signal: controller.signal });
      if (!response.ok) throw new Error(`OAuth introspection failed with HTTP ${response.status}`);
      const payload = await response.json() as { active?: boolean; exp?: number | string };
      if (payload.active !== true) return false;
      if (payload.exp !== undefined && (!Number.isFinite(Number(payload.exp)) || Number(payload.exp) <= Date.now() / 1000)) return false;
      return true;
    } finally { clearTimeout(timer); }
  }
}
function timingSafeEqual(a: string, b: string): boolean {
  const aa = Buffer.from(a); const bb = Buffer.from(b);
  return aa.length === bb.length && (awaitlessCompare(aa, bb));
}
function awaitlessCompare(a: Buffer, b: Buffer): boolean {
  // Fixed-work comparison avoids early exits for equal-length credentials.
  let diff = 0; for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
export function createMCPBastion(options: BastionOptions = {}): MCPBastion { return new MCPBastion(options); }
