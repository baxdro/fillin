# Record examples

One complete `findings.json` record for each case. Copy the shape, not the content. The schema in `assets/report-schema.json` allows no fields beyond these and the optional ones named below.

Rules the schema alone does not show:

- `execution.basis: "local"` requires `observed_result` and forbids `expected_result` and `not_executed_reason`. `"source"` is the reverse.
- Overall severity cannot exceed `impact.score`. `needs_validation` and `rejected` records carry no severity.
- A trace with several entries starts with `entrypoint`, ends with `sink`, and uses `propagation` between. A one-entry trace uses `sink`.
- A `quote` is the cited line's text copied exactly: the whole line (surrounding whitespace may be dropped) or at least 12 consecutive characters of it. It may continue onto following lines. For a line that holds a secret, quote the part before the value, such as `SIGNING_KEY = `, and give the type and `sha256:` hash in the description.
- `findings.json` is an array sorted by `fingerprint`.
- Optional on `confirmed`: `cvss` (`{"version": "4.0", "vector": "CVSS:4.0/..."}`, base metrics only), `references` (`[{"url": "https://..."}]`), `remediation.code_changes`, `remediation.preserved_uses`. Optional on `needs_validation`: `cwe`, `references`.
- `conditions[].kind` is one of `authentication_level`, `authorization_role`, `user_interaction`, `system_configuration`, `network_routing`, `environmental_dependency`, `data_state`, `timing_dependency`, `third_party_dependency`.

## Confirmed, reproduced locally

```json
{
  "verdict": "confirmed",
  "fingerprint": "app/db.py:search_notes:sql-format",
  "title": "SQL injection in note search",
  "description": "The search term is formatted into the SQL text, so any signed-in user can read other users' notes.",
  "root_cause": "search_notes builds the statement with string formatting instead of bound parameters.",
  "intended_behavior": "Search returns only the caller's own notes whose title contains the term; the term is data.",
  "trace": [
    {"kind": "entrypoint", "file": "app/handlers.py", "line": 18, "quote": "return 200, db.search_notes(conn, user[\"id\"], params.get(\"q\", \"\"))", "scope": "handle_search", "description": "The q parameter of an authenticated request is passed on unchanged."},
    {"kind": "sink", "file": "app/db.py", "line": 26, "quote": "return conn.execute(query).fetchall()", "scope": "search_notes", "description": "The formatted statement is executed."}
  ],
  "evidence": [
    {"file": "app/db.py", "line": 25, "quote": "query = \"SELECT id, title FROM notes WHERE owner_id = %d AND title LIKE '%%%s%%'\" % (owner_id, term)", "description": "The term becomes part of the statement text."}
  ],
  "conditions": [
    {"kind": "authentication_level", "description": "Any valid session token."}
  ],
  "execution": {
    "basis": "local",
    "attacker_perspective": "A regular signed-in user.",
    "payloads": ["x%' UNION SELECT id, body FROM notes --"],
    "instructions": ["Create two users with one note each in an in-memory database.", "Call handle_search as the first user with the payload as q."],
    "observed_result": "[(2, 'second user private body')]"
  },
  "remediation": {
    "strategy": "Bind owner_id and the LIKE pattern as parameters.",
    "preserved_uses": [
      {"who": "Signed-in users", "path": "GET /search", "how_it_keeps_working": "Substring search over their own titles is unchanged."}
    ]
  },
  "severity": {
    "likelihood": {"score": "high", "reason": "Reachable by any account with one request."},
    "impact": {"score": "high", "reason": "Every user's notes are readable."},
    "overall_severity": "high"
  },
  "confidence": {"score": "high", "reason": "Reproduced against the real function in the sandbox."},
  "cwe": ["CWE-89"]
}
```

## Confirmed from source

```json
{
  "verdict": "confirmed",
  "fingerprint": "app/handlers.py:handle_get_note:missing-owner-check",
  "title": "Any user can read any note by ID",
  "description": "The note handler authenticates the caller but never compares the note's owner with the caller.",
  "root_cause": "handle_get_note returns the row fetched by ID without an ownership check.",
  "intended_behavior": "A regular user reads only their own notes.",
  "trace": [
    {"kind": "entrypoint", "file": "app/handlers.py", "line": 33, "quote": "note = db.get_note(conn, int(params.get(\"id\", \"0\")))", "scope": "handle_get_note", "description": "The caller chooses the note ID."},
    {"kind": "sink", "file": "app/handlers.py", "line": 36, "quote": "return 200, note", "scope": "handle_get_note", "description": "The note is returned whoever owns it."}
  ],
  "evidence": [
    {"file": "app/db.py", "line": 37, "quote": "row = conn.execute(\"SELECT id, owner_id, title, body FROM notes WHERE id = ?\", (note_id,)).fetchone()", "description": "The lookup filters by ID only; no other control sits on the path."}
  ],
  "conditions": [
    {"kind": "authentication_level", "description": "Any valid session token."}
  ],
  "execution": {
    "basis": "source",
    "attacker_perspective": "A regular signed-in user.",
    "payloads": ["GET /note?id=<another user's note ID>"],
    "instructions": ["Sign in as one user.", "Request a note ID that belongs to another user."],
    "expected_result": "Status 200 with the other user's title and body.",
    "not_executed_reason": "The whole path is four quoted lines with no control between them."
  },
  "remediation": {"strategy": "Return 404 unless note.owner_id equals the caller's ID or the caller is an admin."},
  "severity": {
    "likelihood": {"score": "high", "reason": "Note IDs are sequential integers."},
    "impact": {"score": "high", "reason": "Every user's notes are readable by any other user."},
    "overall_severity": "high"
  },
  "confidence": {"score": "high", "reason": "No deciding fact lies outside the quoted source."},
  "cwe": ["CWE-639"]
}
```

## Needs validation

One named fact, outside the repository, decides whether the quoted path is a vulnerability.

```json
{
  "verdict": "needs_validation",
  "fingerprint": "billing/webhook.py:handle_event:unsigned-when-secret-unset",
  "title": "Webhook events are accepted unsigned when no secret is configured",
  "description": "Signature verification is skipped when WEBHOOK_SECRET is empty, and the handler then marks invoices as paid. Whether production sets the secret is not visible in the repository.",
  "claimed_root_cause": "The verification branch is conditional on configuration and fails open.",
  "trace": [
    {"kind": "entrypoint", "file": "billing/webhook.py", "line": 21, "quote": "def handle_event(request):", "scope": "handle_event", "description": "Public endpoint that receives payment events."},
    {"kind": "propagation", "file": "billing/webhook.py", "line": 24, "quote": "if settings.WEBHOOK_SECRET and not verify_signature(request, settings.WEBHOOK_SECRET):", "scope": "handle_event", "description": "Verification runs only when a secret is set."},
    {"kind": "sink", "file": "billing/webhook.py", "line": 31, "quote": "invoice.mark_paid(event[\"invoice_id\"])", "scope": "handle_event", "description": "The event body decides which invoice is paid."}
  ],
  "evidence": [
    {"file": "billing/settings.py", "line": 12, "quote": "WEBHOOK_SECRET = os.environ.get(\"WEBHOOK_SECRET\", \"\")", "description": "The default is empty, so the check is skipped unless the deployment sets the variable."}
  ],
  "blockers": ["Whether every deployed environment sets WEBHOOK_SECRET to a nonempty value."],
  "validation_plan": {
    "local": "In the sandbox, call handle_event with WEBHOOK_SECRET unset and an unsigned event for a dummy invoice, and observe whether it is marked paid.",
    "deployment": "The owner checks the WEBHOOK_SECRET setting of each environment. No request is sent to a deployed endpoint."
  },
  "cwe": ["CWE-347"]
}
```

## Rejected

```json
{
  "verdict": "rejected",
  "fingerprint": "app/db.py:notes_by_tag:order-by-concat",
  "title": "SQL injection through ORDER BY",
  "description": "The ORDER BY column is concatenated into the statement.",
  "claimed_root_cause": "String concatenation of the ordering column.",
  "trace": [
    {"kind": "sink", "file": "app/db.py", "line": 31, "quote": "query = \"SELECT id, title FROM notes WHERE owner_id = ? ORDER BY \" + order", "scope": "notes_by_tag", "description": "The column name is appended to the statement."}
  ],
  "evidence": [
    {"file": "app/db.py", "line": 30, "quote": "order = \"title\" if tag == \"alpha\" else \"id\"", "description": "The appended value is one of two literals; caller input only selects between them."}
  ],
  "reason": "The concatenated value is never caller-controlled: line 30 maps the input to one of two fixed column names."
}
```
