# Vulnerability Scan Report — `registrations-for-the-events-calendar` v3.2.1

- Generated: 2026-08-03 10:19:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16049b1ce6b04f0f9b343de7a74b7e07298544c1594ff4ab2601a3b64138c780`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/admin-functions.php:976` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-functions.php
+++ b/includes/admin/admin-functions.php
@@ -976 +976 @@
+// FIX: json_decode($custom_data) OR unserialize($custom_data, ['allowed_classes' => false])
 $custom_data = isset( $registration['custom'] ) ? maybe_unserialize( $registration['custom'] ) : array();
```

### 🟢 XSS — `includes/form/form-functions.php:314` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $status)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/form/form-functions.php
+++ b/includes/form/form-functions.php
@@ -314 +314 @@
+// FIX: esc_html( $message_html )   /* or esc_attr / wp_kses_post depending on context */
 echo $message_html;
```

### 🔵 PLUGIN_INSTALL — `includes/admin/class-rtec-admin.php:2615` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches install_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-rtec-admin.php
+++ b/includes/admin/class-rtec-admin.php
@@ -2615 +2615 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			$return = $this->install( $plugin, '', $activate_after );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form/form-functions.php:397` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtec_refresh_event_info`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rtec_refresh_event_info() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/form/form-functions.php:683` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtec_send_unregister_link`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rtec_send_unregister_link() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/services/class-rtec-footer-listener-service.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtec_confirm_unregistration`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler confirm_unregistration() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          registrations-for-the-events-calendar
Version:         3.2.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $custom_data = isset( $registration['custom'] ) ? maybe_unserialize( $registrati
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
