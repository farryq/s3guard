import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("s3guard", () => {
  it("catches public ACLs, wildcard Principal/Action, long presigned URLs, wildcard CORS & HTTP endpoint", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("S3G001-PUBLIC-OBJECT-ACL")).toBe(true);
    expect(rules.has("S3G002-WILDCARD-BUCKET-PRINCIPAL")).toBe(true);
    expect(rules.has("S3G003-LONG-PRESIGNED-URL")).toBe(true);
    expect(rules.has("S3G004-WILDCARD-BUCKET-CORS")).toBe(true);
    expect(rules.has("S3G005-HTTP-STORAGE-ENDPOINT")).toBe(true);
    expect(rules.has("S3G006-WILDCARD-S3-ACTION")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
