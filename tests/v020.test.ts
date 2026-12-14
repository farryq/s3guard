import { describe, expect, it } from "vitest";
import { lintStorageSource } from "../src/auditor.js";

describe("s3guard v0.2.0 rules", () => {
  it("flags S3G007-MISSING-PUT-ENCRYPTION and S3G008-INSECURE-PATH-STYLE-HTTP", () => {
    const code = 'const c = new S3Client({ endpoint: "http://minio.local:9000", forcePathStyle: true });\nawait c.send(new PutObjectCommand({ Bucket: "b", Key: "k" }));\n';
    const f = lintStorageSource(code, "s3.ts");
    expect(f.some((x) => x.rule === "S3G007-MISSING-PUT-ENCRYPTION")).toBe(true);
    expect(f.some((x) => x.rule === "S3G008-INSECURE-PATH-STYLE-HTTP")).toBe(true);
  });
});
