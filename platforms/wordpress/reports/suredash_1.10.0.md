# Vulnerability Scan Report — `suredash` v1.10.0

- Generated: 2026-07-18 13:47:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `536940a6e2584892b790050a641fb63a11952b237abc3d9f3fbc2bf18df170a5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `core/routers/backend.php:2764` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/routers/backend.php
+++ b/core/routers/backend.php
@@ -2764 +2764 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 $users = $wpdb->get_results( $user_query ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- The query is prepared above.
```

### 🟡 SSRF — `core/routers/social-logins.php:697` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/routers/social-logins.php
+++ b/core/routers/social-logins.php
@@ -697 +697 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( $google_response );
```

### 🟡 SSRF — `core/routers/social-logins.php:836` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/routers/social-logins.php
+++ b/core/routers/social-logins.php
@@ -836 +836 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( 'https://oauth2.googleapis.com/tokeninfo?access_token=' . $id_token );
```

## Cross-verified false positives

### ⚫ LFI — `core/cpt/content.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/cpt/content.php
+++ b/core/cpt/content.php
@@ -181 +181 @@
+                    // FIX: use an allowlist; validate_file($_GET['belong_to_course']) and restrict to a known base dir
                     'value' => sanitize_text_field($_GET['belong_to_course']), // phpcs:ignore -- Not require in admin area.
```

---

```
======================================
Round Summary

Target:          suredash
Version:         1.10.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $users = $wpdb->get_results( $user_query ); // phpcs:ignore WordPress.DB.Prepare
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
