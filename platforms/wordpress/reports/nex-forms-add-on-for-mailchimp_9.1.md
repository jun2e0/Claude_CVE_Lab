# Vulnerability Scan Report — `nex-forms-add-on-for-mailchimp` v9.1

- Generated: 2026-09-16 02:23:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3f48ea5d25363a5f19721f4054532a910cdb8fa7d4cc645b9ba509f654553b29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `nex-forms-add-on-for-mailchimp.php:206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/nex-forms-add-on-for-mailchimp.php
+++ b/nex-forms-add-on-for-mailchimp.php
@@ -206 +206 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🔶 BROKEN_ACCESS_CONTROL — `nex-forms-add-on-for-mailchimp.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler nexforms_mc_get_lists is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_reload_mc_list and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `nex-forms-add-on-for-mailchimp.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler nexforms_mc_get_form_fields is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_reload_mc_form_fields and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `nex-forms-add-on-for-mailchimp.php:32` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_reload_mc_list -> nexforms_mc_get_lists`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_reload_mc_list reaches nexforms_mc_get_lists() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `nex-forms-add-on-for-mailchimp.php:122` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_reload_mc_form_fields -> nexforms_mc_get_form_fields`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_reload_mc_form_fields reaches nexforms_mc_get_form_fields() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nex-forms-add-on-for-mailchimp
Version:         9.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
