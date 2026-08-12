# Vulnerability Scan Report — `blossomthemes-email-newsletter` v2.2.11

- Generated: 2026-08-12 01:55:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3314cb81367aacbc692ef511210bbced86709ddef48fd20194b48b04e913aa1c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-blossomthemes-email-newsletter-popup-functions.php:219` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-blossomthemes-email-newsletter-popup-functions.php
+++ b/includes/class-blossomthemes-email-newsletter-popup-functions.php
@@ -219 +219 @@
+// FIX: esc_html( $overlay )   /* or esc_attr / wp_kses_post depending on context */
 echo $overlay; }
```

### 🟢 XSS — `includes/class-blossomthemes-email-newsletter-shortcodes.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-blossomthemes-email-newsletter-shortcodes.php
+++ b/includes/class-blossomthemes-email-newsletter-shortcodes.php
@@ -60 +60 @@
+// FIX: esc_html( $overlay )   /* or esc_attr / wp_kses_post depending on context */
 echo ' bg-img', $overlay;}
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-blossomthemes-email-newsletter-functions.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bten_get_mailing_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bten_get_mailing_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-blossomthemes-email-newsletter-shortcodes.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:subscription_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler blossomthemes_email_newsletter_ajax_callback() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['subscription_response'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-blossomthemes-email-newsletter-form-meta.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=blossomthemes_email_newsletter_setting, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-blossomthemes-email-newsletter-form-meta.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=blossomthemes_email_newsletter_setting, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-blossomthemes-email-newsletter-form-meta.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=blossomthemes_email_newsletter_setting, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-blossomthemes-email-newsletter-form-meta.php:200` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=blossomthemes_email_newsletter_setting, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          blossomthemes-email-newsletter
Version:         2.2.11
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      echo $overlay; }
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
