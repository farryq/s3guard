import { describe, expect, it } from "vitest";
import { generateLeastPrivilegePolicy, lintStorageSource } from "../src/auditor.js";

describe("s3guard v0.3.0 least-privilege bucket policy generator", () => {
  it("generates TLS-enforced least-privilege policy with 0 lint findings", () => {
    const policy = generateLeastPrivilegePolicy("acme-docs", "arn:aws:iam::123456789012:role/app");
    expect(policy).toContain("aws:SecureTransport");
    expect(lintStorageSource(policy, "policy.json")).toHaveLength(0);
  });
});
