# Vulnerability Scan Report — `support-genix-lite` v1.4.49

- Generated: 2026-07-25 02:55:51Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8c9d015a55e77c37a86cec806b7d7bd723d53309844774404a8f3310f4e5256d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `api/v1/ApbdWpsAPI_User.php:436` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/api/v1/ApbdWpsAPI_User.php
+++ b/api/v1/ApbdWpsAPI_User.php
@@ -436 +436 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $movefile = wp_handle_upload($uploadedfile, $upload_overrides);
```

### ⚪ PATH_TRAVERSAL — `core/base_helper.php:225` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/base_helper.php
+++ b/core/base_helper.php
@@ -225 +225 @@
+        // FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
         if (file_put_contents($filename, $data, $flags, $context)) {
```

### ⚪ XSS — `core/base_helper.php:417` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/base_helper.php
+++ b/core/base_helper.php
@@ -417 +417 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             $data = print_r($data, true); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r -- Diagnostic log formatting.
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/Apbd_wps_knowledge_base.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sgkb_article_feedback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_article_feedback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/Apbd_wps_knowledge_base.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgkb_article_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_article_feedback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `traits/Apbd_wps_knowledge_base_searches_trait.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sgkb_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler sgkb_search_data() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          support-genix-lite
Version:         1.4.49
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $movefile = wp_handle_upload($uploadedfile, $upload_overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
