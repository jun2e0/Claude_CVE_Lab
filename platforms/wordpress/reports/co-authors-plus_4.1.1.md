# Vulnerability Scan Report — `co-authors-plus` v4.1.1

- Generated: 2026-08-06 07:50:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f1fe67139403ae939d909137e8ebe67d3ea97ad1719096c2cb52fe8b23b2ff8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 RCE — `php/class-coauthors-guest-authors.php:1015` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/php/class-coauthors-guest-authors.php
+++ b/php/class-coauthors-guest-authors.php
@@ -1015 +1015 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $author_field['sanitize_function'], wp_unslash( $_POST[ $key ] ) );
```

## Cross-verified false positives

### ⚫ XSS — `php/class-coauthors-guest-authors.php:568` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-coauthors-guest-authors.php
+++ b/php/class-coauthors-guest-authors.php
@@ -568 +568 @@
+			// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="updated"><p>' . esc_html( $message ) . '</p></div>';
```

### ⚫ XSS — `php/class-coauthors-guest-authors.php:649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-coauthors-guest-authors.php
+++ b/php/class-coauthors-guest-authors.php
@@ -649 +649 @@
+			// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" id="id" name="id" value="' . esc_attr( (int) $_GET['id'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          co-authors-plus
Version:         4.1.1
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $value = call_user_func( $author_field['sanitize_function'], wp_unslash( $_POST[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
