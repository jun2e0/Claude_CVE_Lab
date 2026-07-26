# Vulnerability Scan Report — `animation-addons-for-elementor` v2.7.1

- Generated: 2026-07-26 04:20:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `15290baf668fd8590bc53d3846b028416838aacd6b898f9cb934abfdcc4ac064`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hook.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aae_post_shares`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler aae_handle_aae_post_shares_count() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcf-addons-frontend'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hook.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aaeaddon_post_reaction`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler aaeaddon_post_lite_reaction_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcf-addons-frontend'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hook.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aae_post_shares`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax aae_handle_aae_post_shares_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hook.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aaeaddon_post_reaction`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax aaeaddon_post_lite_reaction_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/post-rating-handler.php:174` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aaeaddon_submit_post_review_rating`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_lite_post_rating_submission() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcf-addons-frontend'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/post-rating-handler.php:173` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aaeaddon_submit_post_review_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_lite_post_rating_submission() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `widgets/loop-builder/class-template-manager.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/widgets/loop-builder/class-template-manager.php
+++ b/widgets/loop-builder/class-template-manager.php
@@ -237 +237 @@
+// FIX: json_decode($new_template_id) OR unserialize($new_template_id, ['allowed_classes' => false])
 add_post_meta( $new_template_id, $key, maybe_unserialize( $value ) );
```

### ⚫ FILE_UPLOAD — `inc/class-wcf-custom-icon.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcf-custom-icon.php
+++ b/inc/class-wcf-custom-icon.php
@@ -414 +414 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded = wp_handle_upload($_FILES['custom_icon'], $overrides);
```

---

```
======================================
Round Summary

Target:          animation-addons-for-elementor
Version:         2.7.1
Finding:         broken_access_control via unauth-ajax:aae_post_shares
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      aae_post_shares -> aae_handle_aae_post_shares_count()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
