# Vulnerability Scan Report — `athemes-starter-sites` v1.4.1

- Generated: 2026-07-26 14:14:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fbb596bd364b68656d37d94e96eb5efa7de0744427fdceaa6296201eae51cd39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `import/class-import.php:491` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/import/class-import.php
+++ b/import/class-import.php
@@ -491 +491 @@
+// FIX: wp_http_validate_url( $raw ) + host allowlist before the request
 $raw = wp_remote_get( wp_unslash( $file_url ) );
```

### 🟡 SSRF — `import/class-import.php:558` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/import/class-import.php
+++ b/import/class-import.php
@@ -558 +558 @@
+// FIX: wp_http_validate_url( $raw ) + host allowlist before the request
 $raw = wp_remote_get( wp_unslash( $file_url ) );
```

### 🟡 SSRF — `import/class-import.php:634` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/import/class-import.php
+++ b/import/class-import.php
@@ -634 +634 @@
+// FIX: wp_http_validate_url( $raw ) + host allowlist before the request
 $raw = wp_remote_get( wp_unslash( $file_url ) );
```

### 🟡 SSRF — `v2/classes/class-importer.php:1089` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v2/classes/class-importer.php
+++ b/v2/classes/class-importer.php
@@ -1089 +1089 @@
+// FIX: wp_http_validate_url( $raw ) + host allowlist before the request
 $raw = wp_remote_get(
```

### 🟡 SSRF — `v2/classes/class-importer.php:1256` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v2/classes/class-importer.php
+++ b/v2/classes/class-importer.php
@@ -1256 +1256 @@
+// FIX: wp_http_validate_url( $raw ) + host allowlist before the request
 $raw = wp_remote_get(
```

### 🟣 BROKEN_ACCESS_CONTROL — `v2/classes/class-importer.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atss_import_finish`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_import_finish() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          athemes-starter-sites
Version:         1.4.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $raw = wp_remote_get( wp_unslash( $file_url ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
