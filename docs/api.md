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

## `POST /v1/search`

Which plugins (or skills) fit a sentence. JSON body, at most 2 KB, never cached (`Cache-Control: no-store`):

```json
{"q": "tiap pagi cari 10 bisnis di Lampung dan kirim sapaan lewat WhatsApp",
 "k": 8, "kind": "plugin", "channel": "stable", "platform": "linux-x64", "app_version": "0.4.0"}
```

`q` is required, 1 to 512 bytes. `k` is 1 to 20 (default 8), `kind` is `plugin` (default) or `skill`; `channel`,
`platform` and `app_version` filter like `GET /v1/plugins`. Yanked versions are never returned.

```json
{"seq": 12, "mode": "semantic", "model": "cohere.embed-multilingual-v3", "took_ms": 41,
 "items": [{"kind": "plugin", "name": "google-maps-scraper", "version": "0.2.2", "channel": "stable",
            "yanked": null, "deprecated": null, "downloads": null,
            "score": 0.81, "reason": {"field": "steps", "text": "Search places on Google Maps"},
            "statement": "<graphrt.release/1 text>", "signature": "<minisign>"}]}
```

- Items are the items of `GET /v1/plugins` (same `statement` and `signature`, to be verified against the head
  exactly like a listing) plus `score` and `reason`. Best match first.
- `score` (0 to 1) and `reason` are unsigned display data, like `total`: they order and explain, they never
  decide what is installed. `reason.text` is at most 80 characters of the part of the entry that matched best
  (`field` is `name`, `description` or the name of an indexed text such as `overview`, `steps`, `terms`).
- `mode` is `semantic` when the sentence was embedded and compared with the vector index, `lexical` when the
  embedding service failed (or took over 2.5 s) or there is no valid vector index yet: then BM25 over names,
  descriptions and the indexed texts answers, and `model` is `null`. Both are normal answers (`200`).
- Scores below a floor are dropped, so a sentence that fits nothing can answer `items: []`. The floor cannot tell
  every sentence that needs no plugin from a weak match; treat low scores as hints.
- A plugin whose name is said in the sentence ("slack", "xendit") always ranks high, in both modes.
- Errors: `400` (`q`, `k`, `kind`, `channel` or `app_version` invalid, or the body is not JSON; the message never
  repeats what was sent), `413` over 2 KB, `503` before the first head. `GET /v1/search` is `405`.
- Throttle: about 5 requests per second (burst 20) on this route.

**Privacy.** The sentence is read from the body, embedded and ranked, and forgotten: it is not stored, not written
to any log (the service logs `mode`, `took_ms` and the number of results) and not in a URL. The Lambda keeps a
memory-only cache of the last 1000 embeddings keyed by a sha256 of the model and the normalised sentence. In
`semantic` mode the sentence (normalised: lower case, no punctuation) is sent to Amazon Bedrock in
ap-southeast-1 in the Graphrt AWS account. CloudFront's access log, which exists for every request, keeps the
IP address and the request line (`POST /v1/search`, no sentence) for 7 days.

**Vector index.** Written by graphrt-plugins' CI, read from S3 and cached in the Lambda's memory:
`v1/search/current.json` is `{"search": "<manifest text>", "signature": "<minisign>"}` and
`v1/search/<model-id>/<head-seq>.bin` holds the int8 vectors. The manifest text is JSON:

```json
{"model": "cohere.embed-multilingual-v3", "dim": 1024, "head_seq": 12, "bin_sha256": "<hex>",
 "plugins": [{"name": "bmkg", "version": "0.2.0", "statement_sha256": "<hex>",
              "fields": [{"field": "overview", "text_sha256": "<hex>", "offset": 0, "text": "<embedded text>"}]}]}
```

`offset` is a byte offset into the .bin file (`dim` bytes per vector), `text` is the text that was embedded (it
feeds BM25 and `reason`). The signature's trusted comment is
`graphrt search model=<id> head_seq=<n> sha256=<sha256 of the manifest text>`. The service holds no key: it checks
that the comment names this manifest, that the .bin matches `bin_sha256`, that every offset is inside it, and
that each entry's `statement_sha256` is pinned by the head (an entry that is not is ignored). A manifest that
fails a check is ignored and the service answers in `lexical` mode.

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
| `POST /v1/publish/submissions/<id>/complete` | Checks the upload's size and sha256 and queues it for the scan (`scanning`). Asking again while it is `scanning` queues it once more (a lost queue message) |
| `GET /v1/publish/submissions`, `GET /v1/publish/submissions/<id>` | The account's submissions: `uploading`, `scanning`, `pending` (scanned, waiting for a human), `in_review` (`review_url`: the draft pull request), `approved`, `rejected` (`note`), `auto_published` (published by the automatic path from a version a person approved; written by the release of graphrt-plugins, nothing in this service writes it) |

A submission has, besides its metadata: `upload_key` (where the archive is below `v1/`), and once scanned `scan`:

| Field | Meaning |
|-------|---------|
| `scan.verdict` | `reject` (a `block` finding), `review` or `clean`, from the rules alone |
| `scan.complete` | Every layer ran, every file was read, no feed was stale. A scan that is not complete is never `clean` |
| `scan.findings[]` | `{code, class, file, line, message}`, `class` is `block`, `review` or `info`. At most 100 |
| `scan.permissions` | `declared` (manifest), `observed` (capabilities seen in the code), `domains`, `added` (against the last published version) |
| `scan.decision` | `outcome` `rejected` or `review`, `reasons[]` (the rule of the design, a code and a detail), `auto_eligible` |
| `scan.shadow` | Always `true` for now: `auto_eligible` says what would happen, nothing is published by it and a human still reviews everything that is not rejected |

A `block` finding rejects the submission at once (`status` `rejected`, `note` names the codes and files). Everything
else goes to `pending` for a human. A scan that fails, is incomplete or used a feed older than 48 hours is a review,
never a pass and never a rejection. `scan` is absent on submissions made before the scan existed. Clients that do not
know `scanning` or `scan` should show `status` and `note` as they are.

Limits per account (they answer `429`, and the hit is recorded): 10 submissions waiting, 20 per day, 100 per 30 days,
3 plugin names claimed for the first time per week, 2 publisher slugs.

Uploads stay in a quarantine that is never served (`v1/publish/uploads/`). Graphrt reviews each version in a pull request of
Graphrt/graphrt-plugins; the release workflow re-packs and signs what was reviewed and serves the tarball under
`/blobs/tarballs/`. Publisher keys are never trusted (D12). At most 10 submissions per account wait at a time.
