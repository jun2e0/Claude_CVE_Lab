# Vulnerability Scan Report — `instagram-feed` v6.11.3

- Generated: 2026-07-22 11:49:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `905ba3b5ecb9872ed729f314dd1f09c2e3191c5c51fde7cb5406f7cb1b5ab35c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/Builder/SBI_Feed_Saver_Manager.php:357` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBI_Feed_Saver_Manager.php
+++ b/inc/Builder/SBI_Feed_Saver_Manager.php
@@ -357 +357 @@
+// FIX: esc_html( $return['feed_html'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $return['feed_html'];
```

### 🟡 XSS — `inc/Builder/SBI_Source.php:393` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBI_Source.php
+++ b/inc/Builder/SBI_Source.php
@@ -393 +393 @@
+// FIX: esc_html( $source_data )   /* or esc_attr / wp_kses_post depending on context */
 echo sbi_json_encode($source_data);
```

### 🔵 LFI — `admin/SBI_Global_Settings.php:580` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/SBI_Global_Settings.php
+++ b/admin/SBI_Global_Settings.php
@@ -580 +580 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents($_FILES["file"]["tmp_name"]);
```

### 🔵 HEADER_INJECTION — `admin/SBI_Global_Settings.php:637` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/SBI_Global_Settings.php
+++ b/admin/SBI_Global_Settings.php
@@ -637 +637 @@
+		// FIX: strip CR/LF and sanitize before header( $filename )
 		header('Content-disposition: attachment; filename = "' . $filename . '";');
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/if-functions.php:1583` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sbi_dismiss_critical_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sbi_dismiss_critical_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/Builder/SBI_Feed_Saver_Manager.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBI_Feed_Saver_Manager.php
+++ b/inc/Builder/SBI_Feed_Saver_Manager.php
@@ -395 +395 @@
+			// FIX: esc_html( $_POST['feed_json'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode(SBI_Feed_Saver_Manager::import_feed(stripslashes($_POST['feed_json'])));
```

---

```
======================================
Round Summary

Target:          instagram-feed
Version:         6.11.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo $return['feed_html'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
