# Vulnerability Scan Report — `smtp-sendgrid` v1.5.1

- Generated: 2026-07-28 05:07:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1b4b85b10e77804b25f72fa4253eb0ab14cc44094070b4cc912f7b6dfab76083`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Functions.php:215` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -215 +215 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo         = maybe_unserialize( $result->email_to );
```

### 🟡 DESERIALIZE — `includes/Functions.php:350` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -350 +350 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo   = maybe_unserialize( $resultQuery->email_to );
```

---

```
======================================
Round Summary

Target:          smtp-sendgrid
Version:         1.5.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $emailTo         = maybe_unserialize( $result->email_to );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
