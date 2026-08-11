# Vulnerability Scan Report — `lwscache` v2.9

- Generated: 2026-08-11 09:01:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63615aa598b032095db87494293167b5ec608f354bcbb4862b4783019a95f5e0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `admin/class-purger.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-purger.php
+++ b/admin/class-purger.php
@@ -471 +471 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get($url, array('headers' => array('lwsapitoken' => getenv('lwsapitoken')), 'sslverify' => false));
```

### 🟠 XSS — `admin/partials/lws-cache-admin-display.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/partials/lws-cache-admin-display.php
+++ b/admin/partials/lws-cache-admin-display.php
@@ -273 +273 @@
+                    // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo __('You can activate it on your domain "', 'lwscache') . $_SERVER['HTTP_HOST'] . __('" by reading the following documentation : ', 'lwscache'); ?>
```

### 🟡 SSRF — `lwscache.php:455` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lwscache.php
+++ b/lwscache.php
@@ -455 +455 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### ⚪ SSRF — `admin/class-purger.php:520` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-purger.php
+++ b/admin/class-purger.php
@@ -520 +520 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response  = wp_remote_get($purge_url);
```

### 🟣 BROKEN_ACCESS_CONTROL — `lwscache.php:320` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lwscache_donotask_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax lwscache_do_not_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/lws-cache-admin-display.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/lws-cache-admin-display.php
+++ b/admin/partials/lws-cache-admin-display.php
@@ -278 +278 @@
+                    // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo __('You can activate it on your domain "', 'lwscache') . $_SERVER['HTTP_HOST'] . __('" by clicking on the button below: ', 'lwscache'); ?>
```

---

```
======================================
Round Summary

Target:          lwscache
Version:         2.9
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_get($url, array('headers' => array('lwsapitoken' => getenv
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
