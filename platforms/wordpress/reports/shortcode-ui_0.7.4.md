# Vulnerability Scan Report — `shortcode-ui` v0.7.4

- Generated: 2026-07-23 13:35:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d92d96e9529edff5c8b8c10867bc7936f8b74d89e4ea4689f2c7a24c0e6f43b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 7 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/fields/class-shortcode-ui-field-user-select.php:121` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -121 +121 @@
+		// FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
 		if ( isset( $_GET['include'] ) ) {
```

### 🟠 LFI — `inc/fields/class-shortcode-ui-field-user-select.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -123 +123 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include = is_array( $_GET['include'] ) ? $_GET['include'] : explode( ',', $_GET['include'] );
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-post-select.php:139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-post-select.php
+++ b/inc/fields/class-shortcode-ui-field-post-select.php
@@ -139 +139 @@
+		// FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
 		if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-post-select.php:140` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-post-select.php
+++ b/inc/fields/class-shortcode-ui-field-post-select.php
@@ -140 +140 @@
+			// FIX: use an allowlist; validate_file($post__in) and restrict to a known base dir
 			$post__in                          = is_array( $_GET['include'] ) ? $_GET['include'] : explode( ',', $_GET['include'] );
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-term-select.php:145` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-term-select.php
+++ b/inc/fields/class-shortcode-ui-field-term-select.php
@@ -145 +145 @@
+		// FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
 		if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-term-select.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-term-select.php
+++ b/inc/fields/class-shortcode-ui-field-term-select.php
@@ -146 +146 @@
+			// FIX: use an allowlist; validate_file($term__in) and restrict to a known base dir
 			$term__in        = is_array( $_GET['include'] ) ? $_GET['include'] : explode( ',', $_GET['include'] );
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-term-select.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-term-select.php
+++ b/inc/fields/class-shortcode-ui-field-term-select.php
@@ -148 +148 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = array_map( 'intval', $term__in );
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-user-select.php:145` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -145 +145 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if ( $include ) {
```

### 🔵 LFI — `inc/fields/class-shortcode-ui-field-user-select.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -146 +146 @@
+			// FIX: use an allowlist; validate_file($query_args['include']) and restrict to a known base dir
 			$query_args['include'] = $include;
```

### ⚪ LFI — `inc/fields/class-shortcode-ui-field-user-select.php:120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -120 +120 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = null;
```

### ⚪ LFI — `inc/fields/class-shortcode-ui-field-user-select.php:124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/fields/class-shortcode-ui-field-user-select.php
+++ b/inc/fields/class-shortcode-ui-field-user-select.php
@@ -124 +124 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include = array_map( 'absint', stripslashes_deep( $include ) );
```

---

```
======================================
Round Summary

Target:          shortcode-ui
Version:         0.7.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      if ( isset( $_GET['include'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
