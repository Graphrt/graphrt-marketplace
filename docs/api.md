# Marketplace API (v1)

Base URL `https://plugins.graphrt.com`. Read only, JSON, no authentication.

Signed documents are returned as **strings holding the exact signed bytes** (`head`, `statement`) next to their
minisign `signature`. Verify the signature with the Graphrt release key and parse the string afterwards; never
re-serialise it. Everything else in a response (`total`, ordering, `next_cursor`, `seq` outside the head) is
unverified and must not decide what is installed.

## `GET /v1/head`

`{"head": "<graphrt.head/1 text>", "signature": "<minisign>"}`. Trusted comment
`graphrt head seq=<seq> sha256=<sha256 of the head text>`. Cached 60 s. `503` before the first publish.

The head pins, per plugin and skill, every valid statement by sha256, the `stable` / `beta` pointers, `yanked`
versions and `deprecated`. A client keeps the highest `seq` it has seen and refuses an expired head.

## `GET /v1/plugins` and `GET /v1/skills`

The version each name's channel points at. Query parameters (all optional):

| Parameter | Meaning |
|-----------|---------|
| `q` | Search name, display name and description (case insensitive, ranked) |
| `channel` | `stable` (default) or `beta` (a name without a beta shows its stable) |
| `status`, `source`, `tos_risk` | Exact match on the statement's entry |
| `permission` | Has this permission key (`network`, `secrets`, ...) |
| `platform` | Has a build for it (`linux-x64`, `darwin-arm64`, `win32-x64`, ...) or one build for all |
| `app_version` | Only versions whose `min_app_version` is at most this |
| `include_yanked` | `true` to list yanked versions too |
| `sort` | `relevance` (default with `q`), `name` (default), `published` |
| `limit` | 1-200, default 50 |
| `cursor` | `next_cursor` of the previous page |

```json
{"seq": 12, "total": 155, "next_cursor": "50",
 "items": [{"kind": "plugin", "name": "duckdb", "version": "0.1.1", "channel": "stable", "yanked": null,
            "deprecated": null, "statement": "<graphrt.release/1 text>", "signature": "<minisign>"}]}
```

A statement's trusted comment is `graphrt release <kind> <name>@<version> sha256=<sha256 of the statement text>`,
and that sha256 must be the one the head pins for that version.

## `GET /v1/plugins/<name>` and `GET /v1/skills/<name>`

Every pinned version, newest first, plus the head's `stable`, `beta` and `deprecated` for the name.

## `GET /v1/plugins/<name>/<version>`

One version: `{"kind", "name", "version", "channel", "yanked", "statement", "signature"}`. Cached 1 h.

## `GET /v1/healthz`

`{"ok": true, "version": "<service version>", "seq": <head seq or null>, "expires_at", "plugins", "skills", "dropped"}`.
`dropped` counts stored statements left out because they did not match the head's pin.

## `/blobs/*`

Immutable files referenced by statements: `/blobs/icons/<name>`, `/blobs/details/<name>`. Each statement pins
their sha256.

## Download statistics

Unsigned display data from graphrt-plugins' daily `scripts/marketplace-stats.mjs`: GitHub's download count of every
release asset, read once a day. No IP address, user id or anything about who downloaded is kept (D11).

- List items carry `downloads`: `{"total", "last_7_days", "last_30_days"}` (null before the first statistics), and
  `sort=downloads` orders by the last 30 days, then the total.
- `GET /v1/stats`: those three numbers for every plugin and skill, with `generated_at` and `since` (the first day
  counted per day).
- `GET /v1/plugins/<name>/stats` (and `/v1/skills/<name>/stats`): `downloads` with `total`, `last_7_days`,
  `last_30_days`, `versions` (`{"<version>": {"total", "platforms": {"<platform>": n}}}`) and `daily`
  (`[{"date", "count"}]`, up to 90 days).
- `404` before statistics are published.

## Publishers

### `GET /v1/publishers/<slug>`

A publisher's display name and the current stable version of each of its plugins (`items`, like a list), with the
total `downloads`. From the signed statements (`publisher_slug`); official plugins are under `graphrt`.

### Publisher API (`/v1/publish/...`)

Third-party publishers submit plugin versions for review (`graphrt plugin publish` does this). Every request needs
`Authorization: Bearer <graphrt collab access token>` (an account of collab.graphrt.com); the marketplace asks
collab `/v1/me` who it is and never stores the token. Answers are `no-store`.

| Request | What it does |
|---------|--------------|
| `GET /v1/publish/me` | The account and its publishers (`status` `pending` until Graphrt approves the publisher at its first review) |
| `POST /v1/publish/submissions` | `{"publisher", "publisher_name" (first time), "name", "version", "size_bytes", "sha256"}`: claims the publisher slug and the plugin name for this account (first come; official names refused), records the submission (`uploading`) and answers with a presigned `upload` (`PUT`, exact `content-length` and `x-amz-checksum-sha256`, 15 minutes) |
| `POST /v1/publish/submissions/<id>/complete` | Checks the upload's size and sha256 and queues it for review (`pending`) |
| `GET /v1/publish/submissions`, `GET /v1/publish/submissions/<id>` | The account's submissions: `uploading`, `pending`, `in_review` (`review_url`: the draft pull request), `approved`, `rejected` (`note`) |

Uploads stay in a quarantine that is never served. Graphrt reviews each version in a pull request of
Graphrt/graphrt-plugins; the release workflow re-packs and signs what was reviewed and serves the tarball under
`/blobs/tarballs/`. Publisher keys are never trusted (D12). At most 10 submissions per account wait at a time.
