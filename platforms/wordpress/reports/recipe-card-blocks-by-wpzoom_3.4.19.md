# Vulnerability Scan Report — `recipe-card-blocks-by-wpzoom` v3.4.19

- Generated: 2026-08-11 01:19:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a55277543262eb4ed13422ead4b62fe5e8ad73d6eb737bf9e5e6ef83fea6dd59`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |
| 🟣 authz_review | 5 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/classes/class-wpzoom-custom-post.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/classes/class-wpzoom-custom-post.php
+++ b/src/classes/class-wpzoom-custom-post.php
@@ -173 +173 @@
+// FIX: esc_html( $parent_title )   /* or esc_attr / wp_kses_post depending on context */
 echo $parent_title . ' ' . $parent_edit . ' ' . $parent_view;
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-recipe-scanner.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpzoom_search_recipes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax search_recipes() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpzoom_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:236` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_user_info_ai_credits`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_user_info_ai_credits() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:237` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:logout_user_ai_credits`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax logout_user_ai_credits() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:238` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:refresh_ai_credits`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax refresh_ai_credits() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:246` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refresh_ai_credits is [ANY-LOGGED-IN? | CRITICAL] with guard=refresh_user_ai_credits and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:311` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_user_info_ai_credits is [ANY-LOGGED-IN? | CRITICAL] with guard=get_user_info_ai_credits and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-settings.php:2264` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler reset_settings is [ANY-LOGGED-IN? | CRITICAL] with guard=wpzoom-reset-settings-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/classes/class-wpzoom-recipes-page-notice.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice is [NO-GUARD | HIGH] with guard=wp_ajax_rcb_dismiss_recipes_page_notice and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `src/classes/class-wpzoom-settings.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/classes/class-wpzoom-settings.php
+++ b/src/classes/class-wpzoom-settings.php
@@ -329 +329 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $endpoint, [
```

---

```
======================================
Round Summary

Target:          recipe-card-blocks-by-wpzoom
Version:         3.4.19
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      echo $parent_title . ' ' . $parent_edit . ' ' . $parent_view;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
