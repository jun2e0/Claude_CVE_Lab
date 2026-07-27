# Vulnerability Scan Report — `cleverreach-wp` v1.5.25

- Generated: 2026-07-27 01:43:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9013037327205940c0f1953dc15fe04bcfc0a0c2583d45298fb20e877d318a87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ LFI — `Controllers/class-clever-reach-base-controller.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Controllers/class-clever-reach-base-controller.php
+++ b/Controllers/class-clever-reach-base-controller.php
@@ -93 +93 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

### ⚫ LFI — `Controllers/class-clever-reach-event-handler-controller.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Controllers/class-clever-reach-event-handler-controller.php
+++ b/Controllers/class-clever-reach-event-handler-controller.php
@@ -132 +132 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ XSS — `Controllers/class-clever-reach-event-handler-controller.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Controllers/class-clever-reach-event-handler-controller.php
+++ b/Controllers/class-clever-reach-event-handler-controller.php
@@ -106 +106 @@
+			// FIX: esc_html( $verification_token )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $verification_token . ' ' . $secret );
```

---

```
======================================
Round Summary

Target:          cleverreach-wp
Version:         1.5.25
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
