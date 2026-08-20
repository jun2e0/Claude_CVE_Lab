# Vulnerability Scan Report — `extensions-leaflet-map` v5.4

- Generated: 2026-08-20 05:39:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48862a5a4e638fb8ace507af6158e3106f10671f1f910090836cd246e5dd811a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/filemgr/filemgr.php:265` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/filemgr/filemgr.php
+++ b/admin/filemgr/filemgr.php
@@ -265 +265 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="leafexttooltip" href="#" ' .
```

### 🟡 XSS — `admin/filemgr/filemgr.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/filemgr/filemgr.php
+++ b/admin/filemgr/filemgr.php
@@ -279 +279 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="leafexttooltip" href="#" ' .
```

### 🟡 XSS — `admin/filemgr/managefiles-functions.php:107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/filemgr/managefiles-functions.php
+++ b/admin/filemgr/managefiles-functions.php
@@ -107 +107 @@
+// FIX: esc_html( $pagefiles[ $pagenr - 1 ] )   /* or esc_attr / wp_kses_post depending on context */
 echo leafext_files_table( $pagefiles[ $pagenr - 1 ] );
```

---

```
======================================
Round Summary

Target:          extensions-leaflet-map
Version:         5.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo '<span class="leafexttooltip" href="#" ' .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
