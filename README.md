# s3guard

Zero-dependency local **Cloud Object Storage (AWS S3 / GCS / R2) SDK & Policy Security Auditor** — catches `public-read` ACLs, `Principal: "*"` & `s3:*` policies, >24h presigned URLs, wildcard CORS, and plaintext `http://` endpoints with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/s3guard --demo
npx @farryq/s3guard . --sarif --output s3guard.sarif
```

## License
MIT
