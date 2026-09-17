# Vulnerability Scan Report — `genie-image-ai` v1.0.9

- Generated: 2026-09-17 23:13:49Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3d1043c3fd99a1ef66cac4b6cb34c33356c1aa32eab44052c7c47aeb65f2b406`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 6 |

## Findings (candidates / confirmed)

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1 feedback -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1 feedback reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1/license (?P<action>[\w-]+) -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1/license (?P<action>[\w-]+) reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1/parser (?P<param1>[\w-]+)/(?P<pa -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1/parser (?P<param1>[\w-]+)/(?P<pa reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1/store (?P<post_id>[\d]+)/(?P<key -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1/store (?P<post_id>[\d]+)/(?P<key reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1 genie-image/upload -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1 genie-image/upload reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Api\Feedback.php:24` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST genieimage/v1 limit_usage_stats -> action`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST genieimage/v1 limit_usage_stats reaches action() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          genie-image-ai
Version:         1.0.9
Finding:         broken_access_control via REST genieimage/v1 feedback -> action
Status:          sweep_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
