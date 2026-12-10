# Vulnerability Scan Report — `cubewp-forms` v1.1.14

- Generated: 2026-12-10 08:29:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `104ef2138f1acf40e0869b514b32a1d2813e33a36141bc41f44e2bcc01c84094`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `cube/classes/class-cubewp-forms-leads.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $leadID)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-forms-leads.php
+++ b/cube/classes/class-cubewp-forms-leads.php
@@ -86 +86 @@
+// FIX: esc_html( $leadID )   /* or esc_attr / wp_kses_post depending on context */
 echo self::lead_details($leadID); ?>
```

### 🟢 XSS — `cube/classes/class-cubewp-forms-leads.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $leadID)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-forms-leads.php
+++ b/cube/classes/class-cubewp-forms-leads.php
@@ -99 +99 @@
+// FIX: esc_html( $leadID )   /* or esc_attr / wp_kses_post depending on context */
 echo self::cwp_lead_information($leadID); ?>
```

### 🔵 CONTENT_DELETE — `cube/classes/class-cubewp-forms-table.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-forms-table.php
+++ b/cube/classes/class-cubewp-forms-table.php
@@ -159 +159 @@
+                        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
                         wp_delete_post( sanitize_text_field( wp_unslash( $_REQUEST['groupid'] ) ), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `cube/classes/class-cubewp-forms-frontend-custom-form.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cubewp_submit_custom_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cubewp_submit_custom_form() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cubewp_forms_submit'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `cube/classes/class-cubewp-forms-frontend-custom-form.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cubewp_submit_custom_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cubewp_submit_custom_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `cube/classes/class-cubewp-forms-data-table.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cube/classes/class-cubewp-forms-data-table.php
+++ b/cube/classes/class-cubewp-forms-data-table.php
@@ -232 +232 @@
+							// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo esc_attr($selected); ?> value="<?php echo esc_attr($form); ?>"><?php
```

---

```
======================================
Round Summary

Target:          cubewp-forms
Version:         1.1.14
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo self::lead_details($leadID); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
