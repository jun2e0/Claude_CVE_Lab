# Vulnerability Scan Report — `icegram-mailer` v1.0.12

- Generated: 2026-07-29 07:24:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4bb22fad2726437848f32cb67c992358921d1ff7418c31bb3b1e26a205e610a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `includes/feedback/class-ig-feedback.php:2048` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/feedback/class-ig-feedback.php
+++ b/includes/feedback/class-ig-feedback.php
@@ -2048 +2048 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
```

### 🔵 RCE — `includes/class-icegram-mailer-router.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-icegram-mailer-router.php
+++ b/includes/class-icegram-mailer-router.php
@@ -46 +46 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 			$response = call_user_func( array( $handler_class, $method ), $data );
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-icegram-mailer-email-list-table.php:511` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-icegram-mailer-email-list-table.php
+++ b/admin/class-icegram-mailer-email-list-table.php
@@ -511 +511 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `admin/class-icegram-mailer-email-list-table.php:514` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-icegram-mailer-email-list-table.php
+++ b/admin/class-icegram-mailer-email-list-table.php
@@ -514 +514 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          icegram-mailer
Version:         1.0.12
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
