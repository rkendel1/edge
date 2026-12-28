# Resolver wire protocol as used by Edge (observed)

Observed on 2026-12-28 against `@appport/resolver` 0.4.3, running locally with `RESOLVER_ENV=development`. API keys are omitted. Only capabilities and fields shown here are used by Edge.

## Discovery

```
GET /.well-known/appport
{"protocol":"appport/1","manifest":"/appport/manifest","endpoint":"/appport",
 "application":{"id":"dev.appport.resolver","name":"Resolver","version":"0.1.0"},
 "transports":[{"kind":"http","endpoint":"/appport"},{"kind":"websocket","endpoint":"/appport/ws"}]}
```

Liveness: `GET /_resolver/health` returns `{"status":"ok","instance":"…"}`.

## Calls

```
POST /appport
Authorization: Bearer <api key>
Content-Type: application/json

{"protocol":"appport/1","type":"request","requestId":"<unique>",
 "capability":{"name":"resolver.list","version":1},"input":{}}
```

Success: `{"protocol":"appport/1","type":"response","requestId":…,"ok":true,"output":{…},"authorizationDecision":{…}}`.

Failure: `{"ok":false,"error":{"code":"FORBIDDEN","message":"not allowed to read ref://prod/database/url","details":{"reason":"resolver.forbidden","decisionId":"dec_…"}}}`.

Codes seen: `UNAUTHORIZED` (no or invalid key), `FORBIDDEN`, `NOT_FOUND`, `CONFLICT` (`details.currentRevision`), `INVALID_INPUT` (`details.reason`, such as `resolver.schema-mismatch` or `resolver.invalid-binding`), `INVALID_REQUEST` (a malformed envelope).

| Capability | Input (as used) | Output (observed) |
|---|---|---|
| `resolver.list` | `{prefix?}` | `{refs:[{ref, kind, revision, state, updatedAt}]}`, filtered to what the key may read |
| `resolver.resolve` | `{ref}` (never `reveal`) | `{ref, kind, revision, currentRevision, strategy, targets, selected, ttlSeconds, updatedAt}`. For secrets, targets are custody metadata only. **Edge discards `targets` and `selected` except for its own mapping references.** |
| `resolver.put` | `{ref, kind?, schema?, binding?:{value}, secret?, expectedRevision, reason?}` | `{ref, revision}` |
| `resolver.history` | `{ref}` | `{entries:[{revision, action, strategy, targets, actor, reason, at}]}` |
| `resolver.rollback` | `{ref, toRevision, expectedRevision, reason?}` | `{ref, revision}` (a new revision) |
| `resolver.grants` | `{}` | `{grants:[{id, subject, actions, pattern, createdBy, createdAt}]}` (needs `admin`) |
