# Vulnerability Scan Report — `simple-event-planner` v1.5.7

- Generated: 2026-07-25 02:19:06Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `5639e435b91de93bda8c525062277ad646d15d01144bd92c77274bcea161abd8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-simple-event-planner-post-type-event-listing.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-event-planner-post-type-event-listing.php
+++ b/includes/class-simple-event-planner-post-type-event-listing.php
@@ -286 +286 @@
+// FIX: esc_html( $loc_address )   /* or esc_attr / wp_kses_post depending on context */
 echo $loc_address;
```

### 🔵 XSS — `includes/class-simple-event-planner-ajax.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-simple-event-planner-ajax.php
+++ b/includes/class-simple-event-planner-ajax.php
@@ -77 +77 @@
+        // FIX: esc_html( $event_calendar )   /* or esc_attr / wp_kses_post depending on context */
         echo $event_calendar; // phpcs.ignore - it's a JSON String
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-event-planner-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sep_event_option_save`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sep_event_option_save() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sep_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-event-planner
Version:         1.5.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo $loc_address;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
