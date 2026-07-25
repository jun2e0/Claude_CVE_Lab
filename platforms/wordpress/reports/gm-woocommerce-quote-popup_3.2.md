# Vulnerability Scan Report — `gm-woocommerce-quote-popup` v3.2

- Generated: 2026-07-25 15:22:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2a6d3cd32a06e8016cc5b1e6acf86eedcafbef4b4d21fc4d5baf574c2440645e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/GMWQP_Comman.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gmqqp_enquiry`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler gmqqp_enquiry() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gmwqp_ajax_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/GMWQP_Comman.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gmqqp_enquiry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gmqqp_enquiry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/GMWQP_Comman.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/GMWQP_Comman.php
+++ b/includes/GMWQP_Comman.php
@@ -56 +56 @@
+// FIX: esc_html( $arraml )   /* or esc_attr / wp_kses_post depending on context */
 print_r($arraml);
```

### ⚫ SSRF — `includes/GMWQP_Comman.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/GMWQP_Comman.php
+++ b/includes/GMWQP_Comman.php
@@ -130 +130 @@
+		    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		    $response = wp_remote_get("https://www.google.com/recaptcha/api/siteverify?secret={$recaptcha_secret}&response={$recaptcha_response}");
```

---

```
======================================
Round Summary

Target:          gm-woocommerce-quote-popup
Version:         3.2
Finding:         broken_access_control via unauth-ajax:gmqqp_enquiry
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      gmqqp_enquiry -> gmqqp_enquiry()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
