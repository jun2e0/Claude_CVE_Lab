# Vulnerability Scan Report — `ht-easy-google-analytics` v1.9.3

- Generated: 2026-07-28 08:18:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `672fcf934c58b3e440aa8c7ecb759fc072a34da70135c4d4ff6725275c13107e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### ⚪ LFI — `includes/vue-settings/reports/class-ga4-api.php:506` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/vue-settings/reports/class-ga4-api.php
+++ b/includes/vue-settings/reports/class-ga4-api.php
@@ -506 +506 @@
+        // FIX: use an allowlist; validate_file($period_length) and restrict to a known base dir
         $period_length = $this->get_diff_days($date_from, $date_to) + 1; // +1 to include both start and end dates
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/google-ads/class-conversion-tracker.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htga4_clear_pending_conversions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_clear_pending_conversions() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/google-ads/class-upgrade-notice.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htga4_dismiss_upgrade_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/google-ads/class-conversion-tracker.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/google-ads/class-conversion-tracker.php
+++ b/includes/google-ads/class-conversion-tracker.php
@@ -323 +323 @@
+// FIX: esc_html( $pending_conversions )   /* or esc_attr / wp_kses_post depending on context */
 var pendingConversions = <?php echo wp_json_encode( $pending_conversions ); ?>;
```

### ⚫ SSRF — `includes/vue-settings/reports/class-ga4-api.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/vue-settings/reports/class-ga4-api.php
+++ b/includes/vue-settings/reports/class-ga4-api.php
@@ -445 +445 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, $request_args);
```

### ⚫ SSRF — `includes/vue-settings/reports/class-ga4-api.php:995` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/vue-settings/reports/class-ga4-api.php
+++ b/includes/vue-settings/reports/class-ga4-api.php
@@ -995 +995 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, $request_args);
```

### ⚫ SSRF — `includes/vue-settings/reports/class-ga4-api.php:1076` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/vue-settings/reports/class-ga4-api.php
+++ b/includes/vue-settings/reports/class-ga4-api.php
@@ -1076 +1076 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, $request_args);
```

### ⚫ SSRF — `includes/vue-settings/reports/class-ga4-api.php:1159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/vue-settings/reports/class-ga4-api.php
+++ b/includes/vue-settings/reports/class-ga4-api.php
@@ -1159 +1159 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($request_url, $request_args);
```

---

```
======================================
Round Summary

Target:          ht-easy-google-analytics
Version:         1.9.3
Finding:         lfi via include/require
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $period_length = $this->get_diff_days($date_from, $date_to) + 1; // +1 to includ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
