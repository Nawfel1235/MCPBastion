import test from "node:test";
import assert from "node:assert/strict";
import { createMCPBastion, MCPAuthError, SlidingWindowRateLimiter } from "../dist/index.js";

test("accepts configured bearer key and wraps a tool", async () => {
  const events = [];
  const bastion = createMCPBastion({ apiKeys: ["secret-key"], auditLogger: r => events.push(r) });
  const fn = bastion.wrapToolHandler(async value => value + 1, "increment");
  const result = await fn(2, { headers: new Headers({ authorization: "Bearer secret-key" }), ip: "127.0.0.1" });
  assert.equal(result, 3);
  assert.equal(events.at(-1).success, true);
  assert.notEqual(events.at(-1).client_key, "secret-key");
});
test("rejects missing bearer credentials", async () => {
  const bastion = createMCPBastion({ apiKeys: ["secret-key"], auditLogger: () => {} });
  await assert.rejects(bastion.authenticate(new Headers()), MCPAuthError);
});
test("enforces sliding window rate limit", () => {
  const limiter = new SlidingWindowRateLimiter(1, 1000);
  assert.equal(limiter.consume("client", 100).allowed, true);
  const denied = limiter.consume("client", 200);
  assert.equal(denied.allowed, false);
  assert.ok(denied.retryAfterMs > 0);
});
