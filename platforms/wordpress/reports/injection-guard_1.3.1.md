# Vulnerability Scan Report — `injection-guard` v1.3.1

- Generated: 2026-07-17 13:36:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b1248b1ecf42b3163e578951e83bbca3ff295cdf71ab7d2a67c1ad3a4fd60bb5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `functions.php:414` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -414 +414 @@
+// FIX: json_decode($caps) OR unserialize($caps, ['allowed_classes' => false])
 $caps = maybe_unserialize( $row->caps );
```

### 🟡 DESERIALIZE — `templates/dashboard.php:119` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -119 +119 @@
+// FIX: json_decode($ip_logs) OR unserialize($ip_logs, ['allowed_classes' => false])
 $ip_logs = maybe_unserialize($meta['ip_logs'][0]);
```

### 🟡 SSRF — `templates/dashboard.php:167` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -167 +167 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://tools.keycdn.com/geo.json?host='.$ip );
```

### 🟡 XSS — `templates/dashboard.php:188` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -188 +188 @@
+// FIX: esc_html( $customers )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo esc_html($customers->display_name).' - '.$customers->ID; ?></td>
```

### ⚪ LFI — `templates/dashboard.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -48 +48 @@
+		// FIX: use an allowlist; validate_file($_GET['user_id']) and restrict to a known base dir
 		'include'      => isset($_GET['user_id'])?array($_GET['user_id']):array(),
```

## Cross-verified false positives

### ⚫ XSS — `ig_settings.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ig_settings.php
+++ b/ig_settings.php
@@ -20 +20 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" method="post">
```

---

```
======================================
Round Summary

Target:          injection-guard
Version:         1.3.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $caps = maybe_unserialize( $row->caps );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
