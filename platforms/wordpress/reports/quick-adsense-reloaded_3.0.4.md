# Vulnerability Scan Report — `quick-adsense-reloaded` v3.0.4

- Generated: 2026-07-24 05:37:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0e5b4f4dd2e8af4252b64d747a51b4241d5bbca22c4267e244b263d6dd46fb59`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `includes/render-ad-functions.php:1046` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/render-ad-functions.php
+++ b/includes/render-ad-functions.php
@@ -1046 +1046 @@
+// FIX: strip CR/LF and sanitize before header( $id )
 setcookie('wp_quads_carousel_'.$id, json_encode($cads_list), time() + (86400 * 30), "/"); // 86400 = 1 day
```

### 🟢 HEADER_INJECTION — `includes/render-ad-functions.php:1056` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/render-ad-functions.php
+++ b/includes/render-ad-functions.php
@@ -1056 +1056 @@
+// FIX: strip CR/LF and sanitize before header( $id )
 setcookie('wp_quads_carousel_'.$id, json_encode($cads_list), time() + (86400 * 30), "/"); // 86400 = 1 day
```

### 🔵 FILE_UPLOAD — `includes/ad-selling-helper.php:2059` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/ad-selling-helper.php
+++ b/includes/ad-selling-helper.php
@@ -2059 +2059 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded_file = wp_handle_upload( $_FILES['ad_image'], array( 'test_form' => false ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ad-selling-helper.php:2491` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quads_submit_ad_buy_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax quads_handle_ad_buy_form_submission() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ad-selling-helper.php:2781` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quads_submit_disablead_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax quads_handle_submit_disablead_form() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/setup.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:quads_sync_random_ads_in_new_design`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax quadsSyncRandomAdsInNewDesign() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/ad-selling-helper.php:1075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ad-selling-helper.php
+++ b/includes/ad-selling-helper.php
@@ -1075 +1075 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded_file = wp_handle_upload( $_FILES['ad_image'], array( 'test_form' => false ) );
```

### ⚫ FILE_UPLOAD — `includes/helper-functions.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/helper-functions.php
+++ b/includes/helper-functions.php
@@ -180 +180 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded_file = wp_handle_upload( $file, [ 'test_form' => false ] );
```

### ⚫ LFI — `includes/stripe/public/status.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/stripe/public/status.php
+++ b/includes/stripe/public/status.php
@@ -11 +11 @@
+  // FIX: use an allowlist; validate_file($quads_jsonStr) and restrict to a known base dir
   $quads_jsonStr = file_get_contents('php://input');
```

### ⚫ XSS — `includes/admin/tools.php:490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools.php
+++ b/includes/admin/tools.php
@@ -490 +490 @@
+	// FIX: esc_html( $_POST['quads-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_html( wp_strip_all_tags( wp_unslash( $_POST['quads-sysinfo'] ) ) );
```

---

```
======================================
Round Summary

Target:          quick-adsense-reloaded
Version:         3.0.4
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      setcookie('wp_quads_carousel_'.$id, json_encode($cads_list), time() + (86400 * 3
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
