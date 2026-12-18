import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { detectPhishing } from "../src/services/urlDetector.ts";

describe("detectPhishing", () => {
  it("marks a normal HTTPS URL as safe", () => {
    const result = detectPhishing("https://example.com/products");

    assert.equal(result.risk, "safe");
    assert.ok(result.score < 30);
  });

  it("marks a URL with multiple warning signs as high risk", () => {
    const result = detectPhishing(
      "http://login-verify-account-update.secure.account.example.xyz",
    );

    assert.equal(result.risk, "high-risk");
    assert.ok(result.score >= 60);
    assert.ok(result.reasons.length > 1);
  });

  it("detects a known URL shortener", () => {
    const result = detectPhishing("https://bit.ly/example");

    assert.ok(
      result.checks.some(
        (check) => check.label === "Shortened URL" && !check.passed,
      ),
    );
  });
});
