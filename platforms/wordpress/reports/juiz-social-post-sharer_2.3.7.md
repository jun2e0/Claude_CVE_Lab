# Vulnerability Scan Report — `juiz-social-post-sharer` v2.3.7

- Generated: 2026-08-11 01:20:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5750459422d7afbe38918f8ce293903c93a4b02ead4bf0bd593fc7b8ec22c61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 7 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 7 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/admin/metaboxes.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/metaboxes.php
+++ b/inc/admin/metaboxes.php
@@ -40 +40 @@
+// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input id="jsps_metabox_hide_buttons" type="checkbox"' . $checked . ' name="jsps_metabox_hide_buttons" /> <label for="jsps_metabox_hide_buttons">' . __('Hide sharing buttons for this post.', 'juiz-social-post-sharer' ) . '</label>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/actions.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:juiz_sps_order_networks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler juiz_sps_AJAX_order_networks() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/actions.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:juiz_sps_order_networks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax juiz_sps_AJAX_order_networks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/actions.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:jsps-email-friend`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler jsps_ajax_email_friend() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jsps-email-friend'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/actions.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:jsps-click-count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler jsps_ajax_click_count() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jsps-click-count'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/actions.php:178` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:jsps-get-counters`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler jsps_ajax_get_counter() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['jsps-get-counters'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/actions.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jsps-email-friend`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax jsps_ajax_email_friend() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/actions.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jsps-click-count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax jsps_ajax_click_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/front/third-parties/wp-job-manager.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/front/third-parties/wp-job-manager.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          juiz-social-post-sharer
Version:         2.3.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      echo '<input id="jsps_metabox_hide_buttons" type="checkbox"' . $checked . ' name
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
