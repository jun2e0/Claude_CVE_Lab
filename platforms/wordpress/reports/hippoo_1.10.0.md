# Vulnerability Scan Report — `hippoo` v1.10.0

- Generated: 2026-07-26 05:55:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d99505b229f1ca68749ae40b6281fc2527ee52126bbb01d0eeefab1a7617949a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟢 LFI — `app/web_api_auth.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/web_api_auth.php
+++ b/app/web_api_auth.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents($file_tmp_path);
```

### 🟢 LFI — `invoice/helper.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/invoice/helper.php
+++ b/invoice/helper.php
@@ -34 +34 @@
+// FIX: use an allowlist; validate_file($settings['shop_logo']) and restrict to a known base dir
 ? base64_encode(file_get_contents($settings['shop_logo']))
```

### 🟢 LFI — `invoice/helper.php:39` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/invoice/helper.php
+++ b/invoice/helper.php
@@ -39 +39 @@
+// FIX: use an allowlist; validate_file($settings['shipping_courier_logo']) and restrict to a known base dir
 ? base64_encode( file_get_contents( $settings['shipping_courier_logo'] ) ) : '';
```

### 🔵 XSS — `app/app.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/app.php
+++ b/app/app.php
@@ -188 +188 @@
+    // FIX: esc_html( $is_settings_page )   /* or esc_attr / wp_kses_post depending on context */
     <div class="notice notice-error <?php echo $is_settings_page ? '' : 'is-dismissible'; ?> hippoo-rest-api-error">
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/app.php:155` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:hippoo_dismiss_review`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler hippoo_dismiss_review_banner() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['hippoo_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/app.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hippoo_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax hippoo_dismiss_review_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/app.php:219` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hippoo_retry_api_check`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax hippoo_retry_api_check() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/app.php:226` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hippoo_dismiss_api_error`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax hippoo_dismiss_api_error() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hippoo
Version:         1.10.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $file_content = file_get_contents($file_tmp_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
