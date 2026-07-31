# Vulnerability Scan Report — `real-cookie-banner` v5.2.28

- Generated: 2026-07-31 12:40:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c88ad03c8c1c5f0f2e2e332076ef92839de6a1c393fc6d082e87bf25dfa9bc89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `inc/rest/Consent.php:311` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/inc/rest/Consent.php
+++ b/inc/rest/Consent.php
@@ -311 +311 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $deleted = $wpdb->delete($this->getTableName(UserConsent::TABLE_NAME), ['id' => $request->get_param('id')], ['id' => '%d']);
```

### 🟠 SSRF — `inc/rest/Scanner.php:233` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/rest/Scanner.php
+++ b/inc/rest/Scanner.php
@@ -233 +233 @@
+            // FIX: wp_http_validate_url( $result ) + host allowlist before the request
             $result = \wp_remote_get($url, ['redirection' => 0, 'cookies' => $requestArguments['cookies'], 'headers' => $requestArguments['headers'], 'timeout' => $requestArguments['timeout'], 'sslverify' => $requestArguments['sslverify']]);
```

### 🟢 HEADER_INJECTION — `inc/rest/Templates.php:102` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/rest/Templates.php
+++ b/inc/rest/Templates.php
@@ -102 +102 @@
+// FIX: strip CR/LF and sanitize before header( $retryIn )
 \header('Retry-After: ' . $retryIn);
```

### ⚪ OPTIONS_WRITE — `inc/rest/Config.php:399` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/rest/Config.php
+++ b/inc/rest/Config.php
@@ -399 +399 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         \update_option(General::SETTING_COOKIE_POLICY_ID, $result);
```

---

```
======================================
Round Summary

Target:          real-cookie-banner
Version:         5.2.28
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $deleted = $wpdb->delete($this->getTableName(UserConsent::TABLE_NAME), ['id' => 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
