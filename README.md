# graphrt-marketplace

The service behind **plugins.graphrt.com**: a read-only API over the signed Graphrt plugin marketplace.

The plan, threat model and decisions are in Graphrt/graphrt-plugins
[`docs/plans/marketplace-service.md`](https://github.com/Graphrt/graphrt-plugins/blob/main/docs/plans/marketplace-service.md).
In short: graphrt-plugins' release workflow signs one **release statement** per plugin or skill version and one
**head** for the whole marketplace with the Graphrt release key, and writes them to S3. This service reads,
indexes and serves them. It holds no key and cannot change what gets installed: Graphrt Desktop and the
`graphrt` CLI verify every signature, the head's `seq` (never goes back) and `expires_at` themselves.

## Layout

```text
plugins.graphrt.com (CloudFront)
  /v1/*     -> HTTP API -> Lambda (Rust, arm64, read only on s3://graphrt-marketplace-<account>/v1/*)
  /v1/search (POST) -> the same Lambda; embeds the sentence on Bedrock (Cohere Embed Multilingual v3, ap-southeast-1)
  /blobs/*  -> S3 v1/blobs/* (icons, detail files; immutable)

s3://graphrt-marketplace-<account>/v1/
  head.json                     {"head": "<signed text>", "signature": "<minisign>"}
  statements/<sha256>.json      {"statement": "<signed text>", "signature": "<minisign>"}
  blobs/icons/*, blobs/details/*
  search/current.json           signed manifest of the vector index (written by graphrt-plugins' CI)
  search/<model>/<seq>.bin      its int8 vectors
```

Tarballs stay on GitHub Releases (D4); each statement pins their sha256.

## API

See [docs/api.md](docs/api.md). `GET /v1/head`, `GET /v1/plugins?q=...`, `GET /v1/plugins/<name>`,
`GET /v1/plugins/<name>/<version>`, the same under `/v1/skills`, `POST /v1/search` (which plugins fit a sentence) and
`GET /v1/healthz`.

## Develop

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo lambda build --release --arm64 --output-format zip   # needs cargo-lambda and zig
sam validate --lint --template-file template.yaml
```

## Deploy

Only from CI ([deploy.yml](.github/workflows/deploy.yml)): bump `version` in `Cargo.toml` in a pull request and
merge it. The run builds, deploys stack `graphrt-marketplace` in ap-southeast-1, smoke tests the CloudFront
domain and tags `v<version>`. A merge without a bump deploys nothing. Roll back by running the workflow on
`main` with `ref` = an earlier tag.

AWS access is the OIDC role `gha-deploy-graphrt-marketplace` (main only); the stack's resources are created by
`graphrt-marketplace-cfn-exec`, and the Lambda runs as `graphrt-marketplace-api` (read only). All three are in
the `github-deploy-roles` stack in Graphrt/graphrt-landing-page `deploy/aws/ci`.

The custom domain needs an ACM certificate in us-east-1 (requested by the first deploy, validated by a CNAME on
Cloudflare) and a CNAME `plugins.graphrt.com` -> the CloudFront domain (DNS only).

[head-expiry.yml](.github/workflows/head-expiry.yml) fails daily if the live head has fewer than 3 days left
(D6: heads expire after 14 days and are re-signed weekly).

## License

Apache-2.0

## Plugin scan

Submissions are scanned before a human sees them (ClamAV, YARA, offline advisories and the rules of
`graphrt-plugin-scan`); see [docs/scan.md](docs/scan.md). Shadow mode: only a `block` finding changes the outcome.
