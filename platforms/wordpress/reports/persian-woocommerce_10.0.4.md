# Vulnerability Scan Report — `persian-woocommerce` v10.0.4

- Generated: 2026-07-29 08:14:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84c4d3752a7c8422cb5f1ace0715e308904166af4219e04c1c36379dc9b5e822`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `include/class-translate.php:209` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-translate.php
+++ b/include/class-translate.php
@@ -209 +209 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $json['count'] )   /* never interpolate raw */
 $json['count'] = $wpdb->get_var( "SELECT COUNT(*) FROM $this->table{$search}" ) . " مورد";
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/class-notice.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pw_update_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/class-translate.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pw_save_translates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_translates() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `include/class-translate.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/class-translate.php
+++ b/include/class-translate.php
@@ -253 +253 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_POST['s'], home_url() ) )
 				wp_redirect( add_query_arg( [ 's' => urlencode( $_POST['s'] ) ] ) );
```

### ⚫ XSS — `include/class-translate.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/class-translate.php
+++ b/include/class-translate.php
@@ -139 +139 @@
+			// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="s" value="<?php echo esc_attr( sanitize_text_field( $_GET['s'] ?? null ) ); ?>"/>
```

---

```
======================================
Round Summary

Target:          persian-woocommerce
Version:         10.0.4
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $json['count'] = $wpdb->get_var( "SELECT COUNT(*) FROM $this->table{$search}" ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
