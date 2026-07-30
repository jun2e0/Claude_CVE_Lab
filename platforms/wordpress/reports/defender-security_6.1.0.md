# Vulnerability Scan Report — `defender-security` v6.1.0

- Generated: 2026-07-30 08:20:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `924cd7fce3e82e0e234ab70ecd2e248203914807e091cd42a95f6f5a3e361e32`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 PLUGIN_INSTALL — `extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -106 +106 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate = $this->activate_plugin( $plugin_path );
```

### ⚪ PLUGIN_INSTALL — `extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -127 +127 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	public function activate_plugin( string $plugin_slug ) {
```

### ⚪ PLUGIN_INSTALL — `extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -133 +133 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugin( $plugin_slug );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/controller/class-scan.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:defender_process_scan`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/controller/class-webauthn.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:defender_webauthn_verify_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler verify_response() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/controller/class-webauthn.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:defender_webauthn_verify_challenge`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler verify_challenge() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/controller/class-webauthn.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:defender_webauthn_remove_authenticator`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_authenticator() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `extra/hub-connector/inc/class-remote.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/extra/hub-connector/inc/class-remote.php
+++ b/extra/hub-connector/inc/class-remote.php
@@ -86 +86 @@
+		// FIX: use an allowlist; validate_file($raw_json) and restrict to a known base dir
 		$raw_json = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          defender-security
Version:         6.1.0
Finding:         plugin_install via activate_plugin
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $activate = $this->activate_plugin( $plugin_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
