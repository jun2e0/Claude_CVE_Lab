# Vulnerability Scan Report — `wp-flashy-marketing-automation` v2.0.13

- Generated: 2026-08-05 10:20:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ab35c3158df03119c0b178b33254ada6c5827b787d41a25cb9b94183c7f69f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `flashy.php:1856` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/flashy.php
+++ b/flashy.php
@@ -1856 +1856 @@
+                                // FIX: esc_html( $api_key )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="flashy_key" size="64" value="<?php echo $api_key; ?>" id="title">
```

### 🔵 XSS — `flashy.php:2487` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/flashy.php
+++ b/flashy.php
@@ -2487 +2487 @@
+                                    // FIX: esc_html( $api_key )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="text" name="flashy_key" size="64" value="<?php echo $api_key; ?>" id="title">
```

### 🔵 XSS — `flashy.php:2524` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/flashy.php
+++ b/flashy.php
@@ -2524 +2524 @@
+								// FIX: esc_html( $api_key )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo get_home_url() . "/?flashy_export=products&flashy_pagination=true&per_page=100&page=1&key=" . $api_key; ?>
```

### 🔶 XSS — `core/snippets/tracking.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=flashy_account_id)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/snippets/new-contact.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/snippets/new-contact.php
+++ b/core/snippets/new-contact.php
@@ -48 +48 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wp-flashy-marketing-automation
Version:         2.0.13
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      <input type="text" name="flashy_key" size="64" value="<?php echo $api_key; ?>" i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
