# Vulnerability Scan Report — `autocomplete-google-address` v5.5.0

- Generated: 2026-09-01 10:01:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e466b6b1f4c3b72c0fe9df7f7750a387049d5f56a5770be42f1f18adf48ac45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-aga-validation.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-aga-validation.php
+++ b/includes/class-aga-validation.php
@@ -115 +115 @@
+// FIX: wp_http_validate_url( $webhook_url ) + host allowlist before the request
 wp_remote_post( $webhook_url, array(
```

### 🔵 LFI — `includes/class-aga-import-export.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aga-import-export.php
+++ b/includes/class-aga-import-export.php
@@ -98 +98 @@
+        // FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
         $json_content = file_get_contents( $file['tmp_name'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-aga-analytics.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:aga_track_event`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler record_event() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['aga_frontend_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-aga-analytics.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aga_track_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax record_event() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-aga-saved-addresses.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aga_save_address`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax save_address() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-aga-analytics.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler record_event is [PUBLIC | HIGH] with guard=aga_frontend_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-aga-saved-addresses.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_address is [PUBLIC | HIGH] with guard=aga_frontend_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/class-aga-forms.php:272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-aga-forms.php
+++ b/includes/class-aga-forms.php
@@ -272 +272 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta( $new_post_id, $meta_key, maybe_unserialize( $meta_value ) );
```

### ⚫ SSRF — `includes/class-aga-validation.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-aga-validation.php
+++ b/includes/class-aga-validation.php
@@ -51 +51 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, array(
```

### ⚫ SSRF — `includes/class-aga-validation.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in handle_validate_address, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          autocomplete-google-address
Version:         5.5.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      wp_remote_post( $webhook_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
