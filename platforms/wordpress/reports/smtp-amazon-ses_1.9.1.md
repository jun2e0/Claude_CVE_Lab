# Vulnerability Scan Report — `smtp-amazon-ses` v1.9.1

- Generated: 2026-07-27 06:48:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ea8399ff5e4a6d07bdc00fb3180a2a857f872e71fdfdc81662e4c81c68af5ee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Functions.php:214` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -214 +214 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo         = maybe_unserialize( $result->email_to );
```

### 🟡 DESERIALIZE — `includes/Functions.php:349` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -349 +349 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo   = maybe_unserialize( $resultQuery->email_to );
```

---

```
======================================
Round Summary

Target:          smtp-amazon-ses
Version:         1.9.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $emailTo         = maybe_unserialize( $result->email_to );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
