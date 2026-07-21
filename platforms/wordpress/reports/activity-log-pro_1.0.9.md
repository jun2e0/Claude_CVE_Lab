# Vulnerability Scan Report — `activity-log-pro` v1.0.9

- Generated: 2026-07-18 03:49:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `673e402485362a54cba650f988a719b0fc22346fbb07513d21a3b8e91f3e1d8f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/class-alp-admin.php:1422` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-alp-admin.php
+++ b/admin/class-alp-admin.php
@@ -1422 +1422 @@
+// FIX: json_decode($metadata) OR unserialize($metadata, ['allowed_classes' => false])
 $metadata = !empty($log->metadata) ? maybe_unserialize($log->metadata) : array();
```

### 🟡 DESERIALIZE — `admin/class-alp-admin.php:1502` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-alp-admin.php
+++ b/admin/class-alp-admin.php
@@ -1502 +1502 @@
+// FIX: json_decode($log) OR unserialize($log, ['allowed_classes' => false])
 'metadata' => maybe_unserialize($log->metadata),
```

### 🟡 DESERIALIZE — `admin/class-alp-admin.php:1694` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-alp-admin.php
+++ b/admin/class-alp-admin.php
@@ -1694 +1694 @@
+// FIX: json_decode($formatted_log['context']) OR unserialize($formatted_log['context'], ['allowed_classes' => false])
 $formatted_log['context'] = maybe_unserialize($log['metadata']);
```

### 🟡 SSRF — `admin/class-alp-admin.php:2456` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-alp-admin.php
+++ b/admin/class-alp-admin.php
@@ -2456 +2456 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url, array(
```

---

```
======================================
Round Summary

Target:          activity-log-pro
Version:         1.0.9
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $metadata = !empty($log->metadata) ? maybe_unserialize($log->metadata) : array()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
