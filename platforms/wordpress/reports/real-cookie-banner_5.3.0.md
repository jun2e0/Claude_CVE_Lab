# Vulnerability Scan Report — `real-cookie-banner` v5.3.0

- Generated: 2026-09-13 09:40:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `028e1505d82837b3b5a7db4e4efe00433324183e6fccaf3a898aef1db49dd11e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### 🟠 SSRF — `inc/rest/Scanner.php:246` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/rest/Scanner.php
+++ b/inc/rest/Scanner.php
@@ -246 +246 @@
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

### 🔶 SQL_INJECTION — `inc/settings/Revision.php:287` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `inc\rest\Consent.php:258` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /consent -> routePost`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace /consent reaches routePost() with NO authorization guard, and that path touches persist() -> getId() -> actions() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          real-cookie-banner
Version:         5.3.0
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $deleted = $wpdb->delete($this->getTableName(UserConsent::TABLE_NAME), ['id' => 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
