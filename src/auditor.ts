import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".json", ".yaml", ".yml"]);

export function lintStorageSource(content: string, fileLabel = "storage.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\bACL\s*[:=]\s*['"]public-read(?:-write)?['"]/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G001-PUBLIC-OBJECT-ACL", severity: "critical", message: "Object upload sets public-read / public-read-write ACL.", fix: "Use private ACLs and serve public assets through CloudFront/CDN OAC or short-lived presigned URLs." });
    }
    if (/"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G002-WILDCARD-BUCKET-PRINCIPAL", severity: "critical", message: 'Bucket policy grants Principal: "*" public access.', fix: "Restrict Principal to specific IAM roles, accounts, or CloudFront OAC." });
    }
    const expMatch = raw.match(/\b(?:expiresIn|ExpiresIn|Expiration)\s*[:=]\s*(\d+)/);
    if (expMatch && Number(expMatch[1]) > 86400) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G003-LONG-PRESIGNED-URL", severity: "medium", message: `Presigned URL expiration (${expMatch[1]}s) exceeds 24 hours, widening leaked-link exposure.`, fix: "Keep presigned URLs short-lived (e.g. 300–3600 seconds)." });
    }
    if (/\bAllowedOrigins\s*[:=]\s*\[\s*['"]\*['"]\s*\]/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G004-WILDCARD-BUCKET-CORS", severity: "high", message: 'Bucket CORS allows wildcard AllowedOrigins: ["*"].', fix: "Scope AllowedOrigins strictly to your application domain(s)." });
    }
    if (/\bendpoint\s*[:=]\s*['"]http:\/\/(?!localhost|127\.0\.0\.1)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G005-HTTP-STORAGE-ENDPOINT", severity: "high", message: "Object storage client connects over unencrypted HTTP.", fix: "Switch storage endpoint to https://." });
    }
        if (/new\s+PutObjectCommand\s*\(/.test(raw) && !/ServerSideEncryption/i.test(content)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G007-MISSING-PUT-ENCRYPTION", severity: "medium", message: "PutObjectCommand omits ServerSideEncryption (AES256 or aws:kms).", fix: 'Set ServerSideEncryption: "AES256" or "aws:kms" (or enforce default bucket encryption).' });
    }
    if (/\bforcePathStyle\s*:\s*true\b/.test(raw) && /http:\/\//i.test(content)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G008-INSECURE-PATH-STYLE-HTTP", severity: "medium", message: "forcePathStyle: true combined with plaintext HTTP endpoint risks credential interception.", fix: "Use TLS (https://) even for S3-compatible MinIO/R2 endpoints." });
    }
if (/"Action"\s*:\s*(?:"s3:\*"|\[\s*"s3:\*"\s*\])/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "S3G006-WILDCARD-S3-ACTION", severity: "high", message: 'IAM/bucket policy grants broad "s3:*" wildcard action.', fix: "Grant least-privilege actions only (e.g. s3:GetObject, s3:PutObject)." });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && TARGET_EXTS.has(path.extname(e.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    findings.push(...lintStorageSource(fs.readFileSync(fp, "utf8"), path.relative(baseDir, fp) || path.basename(fp)));
  }
  return buildReport(findings, files.length);
}

export function generateLeastPrivilegePolicy(
  bucketName: string,
  roleArn: string,
  actions: string[] = ["s3:GetObject", "s3:PutObject"]
): string {
  return JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "EnforceTLSOnly",
          Effect: "Deny",
          Principal: { AWS: roleArn },
          Action: "s3:GetObject",
          Resource: `arn:aws:s3:::${bucketName}/*`,
          Condition: { Bool: { "aws:SecureTransport": "false" } },
        },
        {
          Sid: "AllowAppRoleLeastPrivilege",
          Effect: "Allow",
          Principal: { AWS: roleArn },
          Action: actions,
          Resource: `arn:aws:s3:::${bucketName}/*`,
        },
      ],
    },
    null,
    2
  );
}

export function buildDemoReport(): AuditReport {
  const demo = `const client = new S3Client({ endpoint: "http://s3.internal.example.com" });
await client.send(new PutObjectCommand({ Bucket: "docs", Key: "a.pdf", ACL: "public-read" }));
const url = await getSignedUrl(client, cmd, { expiresIn: 604800 });
const policy = { "Principal": "*", "Action": "s3:*" };
const cors = { AllowedOrigins: ["*"] };
`;
  return buildReport(lintStorageSource(demo, "src/storage.ts"), 1);
}
