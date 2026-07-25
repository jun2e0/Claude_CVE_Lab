# Vulnerability Scan Report — `epoll-wp-voting` v3.9

- Generated: 2026-07-25 02:38:32Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `ea31b0f3ec31077940bd1db3c9cc2b34badab84aae26891bd996bd823d110bf4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 28 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/addon_admin_actions.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_addon_action_activate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_it_epoll_addon_action_activate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/addon_admin_actions.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_addon_action_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ajax_it_epoll_addon_action_deactivate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/addon_admin_actions.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_addon_action_uninstall`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ajax_it_epoll_addon_action_uninstall() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/theme_admin_actions.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_theme_action_activate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_it_epoll_theme_action_activate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/theme_admin_actions.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_theme_action_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ajax_it_epoll_theme_action_deactivate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/admin_ajax/theme_admin_actions.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:it_epoll_theme_action_uninstall`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ajax_it_epoll_theme_action_uninstall() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `backend/addons/default/backend/actions/it_epoll_opinion.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:it_epoll_opinion_multivote`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ajax_it_epoll_opinion_multivote() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['it_epoll_opinion'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -19 +19 @@
+            // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -20 +20 @@
+            // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -24 +24 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -67 +67 @@
+            // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -68 +68 @@
+            // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -71 +71 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -112 +112 @@
+             // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
              if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -113 +113 @@
+             // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
              if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -117 +117 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -119 +119 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['path'])) $path = sanitize_text_field( wp_unslash( $_POST['data']['path'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon path')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -167 +167 @@
+            // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -168 +168 @@
+            // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -171 +171 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/addon_admin_actions.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/addon_admin_actions.php
+++ b/core/admin/admin_ajax/addon_admin_actions.php
@@ -173 +173 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['url'])) $download_url = sanitize_text_field( wp_unslash( $_POST['data']['url'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon url')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -20 +20 @@
+              // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
               if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -21 +21 @@
+              // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
               if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -24 +24 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -65 +65 @@
+             // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
              if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -66 +66 @@
+             // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
              if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -70 +70 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -107 +107 @@
+            // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -108 +108 @@
+            // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -114 +114 @@
+                // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
                 if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -116 +116 @@
+                // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
                 if(isset($_POST['data']['path'])) $path = sanitize_text_field( wp_unslash( $_POST['data']['path'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon path')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -163 +163 @@
+            // FIX: esc_html( $_POST['wp_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['wp_nonce']))  $nonce = sanitize_text_field( wp_unslash( $_POST['wp_nonce'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Nonce')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -164 +164 @@
+            // FIX: esc_html( $_POST['extension_id'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['extension_id']))  $extension_id = sanitize_text_field( wp_unslash( $_POST['extension_id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -168 +168 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['id'])) $id = sanitize_text_field( wp_unslash( $_POST['data']['id'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon Id')));
```

### ⚫ XSS — `core/admin/admin_ajax/theme_admin_actions.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/admin_ajax/theme_admin_actions.php
+++ b/core/admin/admin_ajax/theme_admin_actions.php
@@ -170 +170 @@
+            // FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
             if(isset($_POST['data']['url'])) $download_url = sanitize_text_field( wp_unslash( $_POST['data']['url'] ) ); else exit(wp_json_encode(array('sts'=>404,'data'=>array(),'msg'=>'Invalid Addon url')));
```

---

```
======================================
Round Summary

Target:          epoll-wp-voting
Version:         3.9
Finding:         broken_access_control via authed-ajax:it_epoll_addon_action_activate
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 28
Root Cause:      wp_ajax_it_epoll_addon_action_activate -> ajax_it_epoll_addon_action_activate()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
