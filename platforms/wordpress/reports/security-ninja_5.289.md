# Vulnerability Scan Report — `security-ninja` v5.289

- Generated: 2026-07-21 15:28:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9f708ada211755aa7efe9b5763cd76ee0871ab598a19a52a4417f6f48df212ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `modules/core-scanner/core-scanner.php:394` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/core-scanner/core-scanner.php
+++ b/modules/core-scanner/core-scanner.php
@@ -394 +394 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $filename );
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `modules/events-logger/events-logger.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/events-logger/events-logger.php
+++ b/modules/events-logger/events-logger.php
@@ -480 +480 @@
+// FIX: json_decode($raw_data) OR unserialize($raw_data, ['allowed_classes' => false])
 $raw_data = maybe_unserialize( $event->raw_data );
```

---

```
======================================
Round Summary

Target:          security-ninja
Version:         5.289
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $content = file_get_contents( $filename );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
