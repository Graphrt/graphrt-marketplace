# Search test fixtures

Copied from `docs/plans/marketplace-plugin-search/` of Graphrt/graphrt-plugins (PR 156), computed once on
2026-12-04 so that no test calls a model:

- `texts.json`: the three indexed texts (`overview`, `steps`, `terms`) of the 159 plugins of the catalog of that
  day, and the 64 test sentences.
- `vectors-cohere-v3.json`: int8 vectors (base64, 1024 bytes each) of those texts with Cohere Embed Multilingual
  v3 (`search_document` for plugin texts, `search_query` for sentences).
- `eval-cases.json`: the sentences with the plugins each should find (`expected`, `any_of`), 7 of them with none.

The sentences and the terms were written by the plan's author, not taken from user logs: treat the numbers they
give as a regression bound, not as a measure of quality in production.
