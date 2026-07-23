# Vulnerability Scan Report — `cue` v2.4.5

- Generated: 2026-07-23 04:11:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4b4e28ed31c1af4225d02bb3e5f460890a7d932c716839b5032b13b7bfee5b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `php/Provider/AJAX.php:166` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/php/Provider/AJAX.php
+++ b/php/Provider/AJAX.php
@@ -166 +166 @@
+		// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 		echo $shortcode; // WPCS: XSS ok.
```

### 🔵 XSS — `trunk/php/Provider/AJAX.php:166` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/trunk/php/Provider/AJAX.php
+++ b/trunk/php/Provider/AJAX.php
@@ -166 +166 @@
+		// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 		echo $shortcode; // WPCS: XSS ok.
```

---

```
======================================
Round Summary

Target:          cue
Version:         2.4.5
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $shortcode; // WPCS: XSS ok.
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
