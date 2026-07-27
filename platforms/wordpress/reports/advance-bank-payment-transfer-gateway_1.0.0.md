# Vulnerability Scan Report — `advance-bank-payment-transfer-gateway` v1.0.0

- Generated: 2026-07-27 10:23:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `77cb777e3e8f60f3ac41d86137b66f55f78de576f154fb393085d92edb570482`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/wc_gateway_advance_bank_transfer.php:506` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wc_gateway_advance_bank_transfer.php
+++ b/classes/wc_gateway_advance_bank_transfer.php
@@ -506 +506 @@
+// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="margin-top:200px;"><strong>'.__( 'Bank Payment Invoice' ).':</strong> <a href="'.$src.'" target="__blank"> '.$file.' </a></div>';
```

### 🟢 FILE_UPLOAD — `includes/hooks.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -76 +76 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment, $filename, 0);
```

### 🟢 XSS — `trunk/classes/wc_gateway_advance_bank_transfer.php:506` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/trunk/classes/wc_gateway_advance_bank_transfer.php
+++ b/trunk/classes/wc_gateway_advance_bank_transfer.php
@@ -506 +506 @@
+// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="margin-top:200px;"><strong>'.__( 'Bank Payment Invoice' ).':</strong> <a href="'.$src.'" target="__blank"> '.$file.' </a></div>';
```

### 🟢 FILE_UPLOAD — `trunk/includes/hooks.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/trunk/includes/hooks.php
+++ b/trunk/includes/hooks.php
@@ -76 +76 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment, $filename, 0);
```

### 🔵 FILE_UPLOAD — `includes/hooks.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -60 +60 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $movefile = wp_handle_upload($_FILES['file'], $upload_overrides);  // wp_handle_upload handles sanitizing of $_FILES data.
```

### 🔵 XSS — `includes/hooks.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -86 +86 @@
+            // FIX: esc_html( $movefile['error'] )   /* or esc_attr / wp_kses_post depending on context */
             echo $movefile['error'];
```

### 🔵 FILE_UPLOAD — `trunk/includes/hooks.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/hooks.php
+++ b/trunk/includes/hooks.php
@@ -60 +60 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $movefile = wp_handle_upload($_FILES['file'], $upload_overrides);  // wp_handle_upload handles sanitizing of $_FILES data.
```

### 🔵 XSS — `trunk/includes/hooks.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/hooks.php
+++ b/trunk/includes/hooks.php
@@ -86 +86 @@
+            // FIX: esc_html( $movefile['error'] )   /* or esc_attr / wp_kses_post depending on context */
             echo $movefile['error'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:invoice_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax abpt_ajax_process_request() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/hooks.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:invoice_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax abpt_ajax_process_request() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advance-bank-payment-transfer-gateway
Version:         1.0.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      echo '<div style="margin-top:200px;"><strong>'.__( 'Bank Payment Invoice' ).':</
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
