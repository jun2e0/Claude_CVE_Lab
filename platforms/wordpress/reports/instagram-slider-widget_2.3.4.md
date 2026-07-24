# Vulnerability Scan Report — `instagram-slider-widget` v2.3.4

- Generated: 2026-07-24 03:19:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `492e7340d20b61774da17a32627a33fbd6a2a362c48ab4f1eb7e17337cc1547b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `components/instagram/includes/class-instagram-feed.php:482` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -482 +482 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟢 SSRF — `components/instagram/includes/class-instagram-feed.php:509` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -509 +509 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( $args, $url ) );
```

### 🟢 SSRF — `components/instagram/includes/class-instagram-feed.php:520` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -520 +520 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

## Cross-verified false positives

### ⚫ SSRF — `components/instagram/includes/class-instagram-feed.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -412 +412 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url ); // phpcs:ignore
```

### ⚫ SSRF — `components/instagram/includes/class-instagram-feed.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -422 +422 @@
+// FIX: wp_http_validate_url( $stories_response ) + host allowlist before the request
 $stories_response = wp_remote_get( $url );
```

### ⚫ SSRF — `components/instagram/includes/class-instagram-feed.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -452 +452 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );  // phpcs:ignore
```

### ⚫ SSRF — `components/instagram/includes/class-instagram-feed.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/components/instagram/includes/class-instagram-feed.php
+++ b/components/instagram/includes/class-instagram-feed.php
@@ -535 +535 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response                = wp_remote_get( $url, [
```

### ⚫ OPEN_REDIRECT — `admin/pages/widgets.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/widgets.php
+++ b/admin/pages/widgets.php
@@ -163 +163 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( $_SERVER['REQUEST_URI'] );
```

---

```
======================================
Round Summary

Target:          instagram-slider-widget
Version:         2.3.4
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
