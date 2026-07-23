# Vulnerability Scan Report — `wp-popups-lite` v2.2.0.7

- Generated: 2026-07-23 07:42:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `29e8fb4476eaa6dada9106e13cdf48d7390c828fd63f3101afdf6fc6e582bd9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/includes/functions.php:459` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/includes/functions.php
+++ b/src/includes/functions.php
@@ -459 +459 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 $output .= ( print_r( $data, true ) );
```

### 🟢 XSS — `src/includes/functions.php:467` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/includes/functions.php
+++ b/src/includes/functions.php
@@ -467 +467 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🔵 RCE — `src/includes/admin/class-settings.php:114` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/includes/admin/class-settings.php
+++ b/src/includes/admin/class-settings.php
@@ -114 +114 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $field['filter'], $value, $id, $field, $value_prev );
```

### 🔵 LFI — `src/includes/admin/class-tools.php:462` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/includes/admin/class-tools.php
+++ b/src/includes/admin/class-tools.php
@@ -462 +462 @@
+			// FIX: use an allowlist; validate_file($popups) and restrict to a known base dir
 			$popups = json_decode( file_get_contents( $_FILES['file']['tmp_name'] ), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/includes/admin/ajax-actions.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wppopups_new_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wppopups_new_popup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/includes/admin/ajax-actions.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wppopups_update_popup_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wppopups_update_popup_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/includes/admin/class-review.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wppopups_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `src/includes/admin/ajax-actions.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/includes/admin/ajax-actions.php
+++ b/src/includes/admin/ajax-actions.php
@@ -494 +494 @@
+	// FIX: wp_http_validate_url( $headers ) + host allowlist before the request
 	$headers = wp_remote_head( $_POST['plugin'], apply_filters( 'wppopups_remote_request_args', [ 'timeout' => 60 ] ) );
```

### ⚫ XSS — `src/includes/class-rules.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/class-rules.php
+++ b/src/includes/class-rules.php
@@ -303 +303 @@
+		// FIX: esc_html( $remove )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( [ 'success' => apply_filters( 'wppopups_remove_popups_from_loop', array_values( $remove ), $popups ) ] );
```

### ⚫ XSS — `src/includes/providers/class-base.php:848` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/providers/class-base.php
+++ b/src/includes/providers/class-base.php
@@ -848 +848 @@
+				        // FIX: esc_html( $_GET['popup_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				        data-popup_id="<?php echo absint( $_GET['popup_id'] ); ?>"
```

---

```
======================================
Round Summary

Target:          wp-popups-lite
Version:         2.2.0.7
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      $output .= ( print_r( $data, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
