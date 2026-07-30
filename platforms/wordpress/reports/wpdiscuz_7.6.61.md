# Vulnerability Scan Report — `wpdiscuz` v7.6.61

- Generated: 2026-07-30 08:25:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a74d27619b21e04bfc95f608487f393e04481f9aed4926a476746e711783554b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 8 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `options/html-options.php:869` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/options/html-options.php
+++ b/options/html-options.php
@@ -869 +869 @@
+// FIX: use an allowlist; validate_file($filePath) and restrict to a known base dir
 include_once $filePath;
```

### 🟡 XSS — `themes/default/comment-form.php:235` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/themes/default/comment-form.php
+++ b/themes/default/comment-form.php
@@ -235 +235 @@
+// FIX: esc_html( $wpdiscuz )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters("wpdiscuz_user_settings_button", "<div class='wpdiscuz-user-settings wpd-info wpd-not-clicked' wpd-tooltip='" . esc_attr($wpdiscuz->options->getPhrase("wc_content_and_settings")) . "'  wpd-tooltip-position='right'><i class='fas fa-user-cog'></i></div>", $currentUser, $currentUserEmail);
```

### 🔵 LFI — `options/class.WpdiscuzOptions.php:1990` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options/class.WpdiscuzOptions.php
+++ b/options/class.WpdiscuzOptions.php
@@ -1990 +1990 @@
+                        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                         if ($data = file_get_contents($file["tmp_name"])) {
```

### 🔵 LFI — `options/class.WpdiscuzOptions.php:2008` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options/class.WpdiscuzOptions.php
+++ b/options/class.WpdiscuzOptions.php
@@ -2008 +2008 @@
+                        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                         if ($data = file_get_contents($file["tmp_name"])) {
```

### 🔵 OPTIONS_WRITE — `utils/class.WpdiscuzHelper.php:615` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/utils/class.WpdiscuzHelper.php
+++ b/utils/class.WpdiscuzHelper.php
@@ -615 +615 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option(self::OPTION_SLUG_SHOW_DEMO, intval($_GET["show"]));
```

### 🟣 BROKEN_ACCESS_CONTROL — `class.WpdiscuzCore.php:136` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdLoadMoreComments`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler loadMoreComments() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class.WpdiscuzCore.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdSorting`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler sorting() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdReadMore`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler readMore() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdGetInlineCommentForm`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler getInlineCommentForm() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdUserRate`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler userRate() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperAjax.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdUserRate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax userRate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperEmail.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdAddSubscription`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler addSubscription() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpdiscuz_subscribe_form_nonce_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `utils/class.WpdiscuzHelperEmail.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdCheckNotificationType`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler checkNotificationType() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpdiscuz
Version:         7.6.61
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      include_once $filePath;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
