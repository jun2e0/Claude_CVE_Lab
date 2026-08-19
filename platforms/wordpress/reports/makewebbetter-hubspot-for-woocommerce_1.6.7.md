# Vulnerability Scan Report — `makewebbetter-hubspot-for-woocommerce` v1.6.7

- Generated: 2026-08-19 14:53:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a4070f16144ee91b2997c4cad55d28814633505452f201c7b20508688bf25908`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 7 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/class-hubwoo-ajax-handler.php:2250` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-hubwoo-ajax-handler.php
+++ b/includes/class-hubwoo-ajax-handler.php
@@ -2250 +2250 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = unserialize( $value['response'] ); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_historical_contact_sync`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_historical_contact_sync() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_historical_products_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_historical_products_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_hide_rev_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_hide_rev_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_hide_hpos_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_hide_hpos_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_hide_festive_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_hide_festive_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:113` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_fetch_deal_stages`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_fetch_deal_stages() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-hubwoo-ajax-handler.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hubwoo_fetch_update_pipelines`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hubwoo_fetch_update_pipelines() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-hubwoo-ajax-handler.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-hubwoo-ajax-handler.php
+++ b/includes/class-hubwoo-ajax-handler.php
@@ -210 +210 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `includes/class-hubwoo-ajax-handler.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-hubwoo-ajax-handler.php
+++ b/includes/class-hubwoo-ajax-handler.php
@@ -277 +277 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

---

```
======================================
Round Summary

Target:          makewebbetter-hubspot-for-woocommerce
Version:         1.6.7
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $response = unserialize( $value['response'] ); //phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
