# Vulnerability Scan Report — `betterlinks` v3.1.5

- Generated: 2026-10-15 22:57:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3cc04a0957fb0b592c177fa573e042b3a862cea04237a860db828fbadd50dbe5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `includes/Mcp/Mcp_Manager.php:988` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Mcp_Manager.php
+++ b/includes/Mcp/Mcp_Manager.php
@@ -988 +988 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Retry-After', (string) Mcp_Rate_Limiter::retry_after() );
```

### 🟢 HEADER_INJECTION — `includes/Mcp/Mcp_Manager.php:1011` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Mcp_Manager.php
+++ b/includes/Mcp/Mcp_Manager.php
@@ -1011 +1011 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### 🟢 HEADER_INJECTION — `includes/Mcp/Mcp_Manager.php:1015` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Mcp_Manager.php
+++ b/includes/Mcp/Mcp_Manager.php
@@ -1015 +1015 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/Mcp_OAuth.php:416` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $body)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Mcp_OAuth.php
+++ b/includes/Mcp/Mcp_OAuth.php
@@ -416 +416 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( ! add_option( self::claim_key( $chash ), time(), '', false ) ) {
```

### 🔵 OPTIONS_WRITE — `includes/Admin/Ajax.php:376` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Ajax.php
+++ b/includes/Admin/Ajax.php
@@ -376 +376 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( BETTERLINKS_LINKS_OPTION_NAME, $response );
```

### 🔵 OPTIONS_WRITE — `includes/Admin/Ajax.php:1273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Ajax.php
+++ b/includes/Admin/Ajax.php
@@ -1273 +1273 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( BETTERLINKS_CUSTOM_DOMAIN_MENU, !empty( $response['enable_custom_domain_menu'] ) ? $response['enable_custom_domain_menu'] : false );
```

### 🔵 OPTIONS_WRITE — `includes/Admin/Ajax.php:1276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Ajax.php
+++ b/includes/Admin/Ajax.php
@@ -1276 +1276 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( BETTERLINKS_LINKS_OPTION_NAME, $response );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/Ajax.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:betterlinks__js_analytics_tracking`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler js_analytics_tracking() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Mcp/Mcp_Manager.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Mcp_Manager.php
+++ b/includes/Mcp/Mcp_Manager.php
@@ -463 +463 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request->set_body( (string) file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          betterlinks
Version:         3.1.5
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $response->header( 'Retry-After', (string) Mcp_Rate_Limiter::retry_after() );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
