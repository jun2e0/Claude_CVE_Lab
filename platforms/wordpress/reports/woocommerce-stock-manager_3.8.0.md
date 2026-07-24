# Vulnerability Scan Report — `woocommerce-stock-manager` v3.8.0

- Generated: 2026-07-24 08:09:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40831a6ba9b042337ca62dc908175f3e291c1fdfd1bec43d5fd8b732aa92a10e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `admin/views/import-export.php:181` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/views/import-export.php
+++ b/admin/views/import-export.php
@@ -181 +181 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							if ( move_uploaded_file( $_FILES['uploadFile']['tmp_name'], $target_dir ) ) { // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-stock-manager.php:306` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wsm_klawoo_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wsm_klawoo_subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `woocommerce-stock-manager.php:340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/woocommerce-stock-manager.php
+++ b/woocommerce-stock-manager.php
@@ -340 +340 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $options );
```

### ⚫ XSS — `admin/views/import-export.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/import-export.php
+++ b/admin/views/import-export.php
@@ -184 +184 @@
+								// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 								printf( esc_html__( 'The file %1$s has been uploaded', 'woocommerce-stock-manager' ), basename( $uploaded_file ) ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          woocommerce-stock-manager
Version:         3.8.0
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      if ( move_uploaded_file( $_FILES['uploadFile']['tmp_name'], $target_dir ) ) { //
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
