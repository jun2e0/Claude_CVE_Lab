# Vulnerability Scan Report — `wp-user-manager` v2.9.18

- Generated: 2026-07-22 08:56:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f1cc6192f1d2be51faa8d6f93f6a98ec4b8ecde17dc6638ac9b27010f58fccc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `vendor-dist/wp-user-manager/wp-notices/wp-notices.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
+++ b/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
@@ -177 +177 @@
+        // FIX: esc_html( $instance )   /* or esc_attr / wp_kses_post depending on context */
         echo self::$instance->dismiss_notice($id);
```

### 🟡 SSRF — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -532 +532 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `includes/updates/WPUM_EDD_SL_Plugin_Updater.php:539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
+++ b/includes/updates/WPUM_EDD_SL_Plugin_Updater.php
@@ -539 +539 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `vendor-dist/symfony/translation/Resources/bin/translation-status.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-dist/symfony/translation/Resources/bin/translation-status.php
+++ b/vendor-dist/symfony/translation/Resources/bin/translation-status.php
@@ -49 +49 @@
+// FIX: esc_html( $argv[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo \str_replace('translation-status.php', $argv[0], $usageInstructions);
```

### 🔵 XSS — `vendor-dist/wp-user-manager/wp-notices/wp-notices.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
+++ b/vendor-dist/wp-user-manager/wp-notices/wp-notices.php
@@ -105 +105 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             \printf('<div id="%3$s" class="%1$s"><p>%2$s</p></div>', \trim(\implode(' ', $class)), $notice['content'], "tdp-{$id}");
```

---

```
======================================
Round Summary

Target:          wp-user-manager
Version:         2.9.18
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo self::$instance->dismiss_notice($id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
