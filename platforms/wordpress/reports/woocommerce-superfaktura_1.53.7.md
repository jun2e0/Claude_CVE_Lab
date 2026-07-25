# Vulnerability Scan Report — `woocommerce-superfaktura` v1.53.7

- Generated: 2026-07-25 06:25:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `570b77e92757c1fdd55b59c83f3a2d80774d4bdb218ed617aaa86e3b28878381`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-wc-superfaktura.php:2254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-superfaktura.php
+++ b/includes/class-wc-superfaktura.php
@@ -2254 +2254 @@
+			// FIX: esc_html( $result['response'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo $result['response']['code'] ?? 'ERROR';
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-sf-checkout-block.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-sf-checkout-block.php
+++ b/includes/class-wc-sf-checkout-block.php
@@ -407 +407 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-wc-sf-checkout-block.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-sf-checkout-block.php
+++ b/includes/class-wc-sf-checkout-block.php
@@ -428 +428 @@
+			// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 			$raw_input = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/class-wc-sf-admin.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-sf-admin.php
+++ b/includes/class-wc-sf-admin.php
@@ -174 +174 @@
+				// FIX: esc_html( $_GET['sf_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses( '<div class="notice notice-warning is-dismissible"><p>' . wp_unslash( $_GET['sf_msg'] ) . '</p></div>', $this->wc_sf->allowed_tags );
```

---

```
======================================
Round Summary

Target:          woocommerce-superfaktura
Version:         1.53.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo $result['response']['code'] ?? 'ERROR';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
