# Vulnerability Scan Report — `hungarian-pickup-points-for-woocommerce` v4.2.5

- Generated: 2026-07-28 05:46:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4de9ed13d63cb908b393818a60d520a724db210496a1fcb971026f63f77e401`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-pro.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-pro.php
+++ b/includes/class-pro.php
@@ -75 +75 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(self::$activation_url.'activate', $args);
```

### 🟡 SSRF — `includes/providers/class-kvikk.php:1133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/providers/class-kvikk.php
+++ b/includes/providers/class-kvikk.php
@@ -1133 +1133 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( $this->api_url.'account-details', array(
```

### 🟡 SSRF — `includes/providers/class-kvikk.php:1214` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/providers/class-kvikk.php
+++ b/includes/providers/class-kvikk.php
@@ -1214 +1214 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( $this->api_url.'delivery-note', array(
```

### 🔵 LFI — `index.php:1319` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1319 +1319 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = file_get_contents($file);
```

### ⚪ LFI — `index.php:232` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -232 +232 @@
+				// FIX: use an allowlist; validate_file($file_handle) and restrict to a known base dir
 				if ( $file_handle = @fopen( trailingslashit( $file['base'] ) . $file['file'], 'w' ) ) {
```

### ⚪ PATH_TRAVERSAL — `index.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -233 +233 @@
+					// FIX: sanitize_file_name( basename( $file_handle ) ) + base-dir containment check
 					fwrite( $file_handle, $file['content'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-customizer.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vp_woo_pont_save_design`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_design() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/providers/class-kvikk.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vp_woo_pont_validate_kvikk_api_key`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax validate_api_key() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/providers/class-kvikk.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vp_woo_pont_hide_kvikk_promo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax hide_ad() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/providers/class-kvikk.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vp_woo_pont_kvikk_foxpost_packeta_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax hide_foxpost_packeta_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/providers/class-kvikk.php:1402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/providers/class-kvikk.php
+++ b/includes/providers/class-kvikk.php
@@ -1402 +1402 @@
+			// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 			$raw_post_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          hungarian-pickup-points-for-woocommerce
Version:         4.2.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(self::$activation_url.'activate', $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
