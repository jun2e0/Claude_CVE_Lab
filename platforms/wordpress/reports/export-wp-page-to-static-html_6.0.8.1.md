# Vulnerability Scan Report — `export-wp-page-to-static-html` v6.0.8.1

- Generated: 2026-07-29 01:33:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07104054fd0201712f1d835096bf93ca638f737d98bc2eba5637956f8b796214`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ PATH_TRAVERSAL — `includes/class-rest.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest.php
+++ b/includes/class-rest.php
@@ -490 +490 @@
+                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                 @unlink($path);
```

### ⚪ PATH_TRAVERSAL — `includes/class-rest.php:1441` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest.php
+++ b/includes/class-rest.php
@@ -1441 +1441 @@
+                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                 unlink($path);
```

### ⚪ PATH_TRAVERSAL — `includes/class-rest.php:1465` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-rest.php
+++ b/includes/class-rest.php
@@ -1465 +1465 @@
+                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                 unlink($path);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wp_to_html_check_pdf_limit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_check_limit() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_to_html_pdf_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wp_to_html_increment_pdf_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_increment_count() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp_to_html_pdf_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-pdf-generator.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wp_to_html_increment_pdf_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_increment_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          export-wp-page-to-static-html
Version:         6.0.8.1
Finding:         path_traversal via unlink
Status:          needs_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      @unlink($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
