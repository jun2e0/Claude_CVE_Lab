# Vulnerability Scan Report — `shortpixel-adaptive-images` v3.11.5

- Generated: 2026-07-22 09:51:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f4f7edc9c3bdcbf0892906de0bc7fba0c26d77f3bc544898e0aa865a5758f088`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/actions/feedback.actions.class.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/actions/feedback.actions.class.php
+++ b/includes/actions/feedback.actions.class.php
@@ -28 +28 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 					$response = call_user_func( [ Actions::class, 'handle' . $action ], $data );
```

### 🟠 RCE — `includes/actions/help.actions.class.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/actions/help.actions.class.php
+++ b/includes/actions/help.actions.class.php
@@ -26 +26 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 				$response = call_user_func( [ 'self', 'handle' . $action ], isset( $data ) ? $data : null );
```

### 🟠 RCE — `includes/actions/lqip.actions.class.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/actions/lqip.actions.class.php
+++ b/includes/actions/lqip.actions.class.php
@@ -32 +32 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 					$response = call_user_func( [ 'self', 'handle' . $action ], is_array( $data ) ? $data : null );
```

### 🟠 RCE — `includes/actions/notice.actions.class.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/actions/notice.actions.class.php
+++ b/includes/actions/notice.actions.class.php
@@ -28 +28 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
                     $response = call_user_func([self::class, $method], $data, $ctrl);
```

### 🟠 RCE — `includes/actions/page.actions.class.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/actions/page.actions.class.php
+++ b/includes/actions/page.actions.class.php
@@ -32 +32 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 				$response = call_user_func( [ Actions::class, 'handle' . $page ], isset( $data ) ? $data : null );
```

### 🟠 LFI — `includes/controllers/page.class.php:299` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/controllers/page.class.php
+++ b/includes/controllers/page.class.php
@@ -299 +299 @@
+                        // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
                         $settings = json_decode(file_get_contents($_FILES['import_settings_file'] ["tmp_name"]));
```

### 🟠 XSS — `includes/front/vanilla-js-loader.class.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches short_echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/includes/front/vanilla-js-loader.class.php
+++ b/includes/front/vanilla-js-loader.class.php
@@ -54 +54 @@
+                        // FIX: esc_html( $vjsVer )   /* or esc_attr / wp_kses_post depending on context */
                         + ".<?=$vjsVer?><?=($dbg ? '.dev' : '')?>.min.js?v=<?= SHORTPIXEL_AI_VERSION ?>";
```

---

```
======================================
Round Summary

Target:          shortpixel-adaptive-images
Version:         3.11.5
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $response = call_user_func( [ Actions::class, 'handle' . $action ], $data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
