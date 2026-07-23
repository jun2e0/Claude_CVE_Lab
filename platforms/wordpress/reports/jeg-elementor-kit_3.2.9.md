# Vulnerability Scan Report — `jeg-elementor-kit` v3.2.9

- Generated: 2026-07-23 02:26:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3629947b4ae9e31316e31a89bebd5ba64acdedfee4268d1b8ba7b639814b79ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 SSRF — `class/admin/class-api.php:2894` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -2894 +2894 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $data->paths->{$template_name} . '/' . $template_file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class/banner/class-banner.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jkit_notice_banner_upgrade_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close_banner_upgrade() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `class/admin/class-api.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -495 +495 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -605 +605 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include  = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -694 +694 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -789 +789 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field( $request->get_param( 'include' ) );
```

### ⚫ LFI — `class/admin/class-api.php:874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/admin/class-api.php
+++ b/class/admin/class-api.php
@@ -874 +874 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field( $request->get_param( 'include' ) );
```

---

```
======================================
Round Summary

Target:          jeg-elementor-kit
Version:         3.2.9
Finding:         ssrf via wp_remote
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 5
Root Cause:      $response = wp_remote_get( $data->paths->{$template_name} . '/' . $template_file
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
