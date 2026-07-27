# Vulnerability Scan Report — `falcon` v2.11.0

- Generated: 2026-07-27 11:26:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f1899037d3b475bf2527180387cece71daf4e455e86fd2a1d2457d6b3222886`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `src/Settings.php:312` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Settings.php
+++ b/src/Settings.php
@@ -312 +312 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo $data; // phpcs:ignore
```

### 🔵 LFI — `src/Settings.php:326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Settings.php
+++ b/src/Settings.php
@@ -326 +326 @@
+		// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 		$file_content = file_get_contents( $file['tmp_name'] ); // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Settings.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:falcon_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Settings.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:falcon_import_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          falcon
Version:         2.11.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $data; // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
