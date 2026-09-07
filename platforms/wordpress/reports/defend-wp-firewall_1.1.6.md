# Vulnerability Scan Report — `defend-wp-firewall` v1.1.6

- Generated: 2026-09-07 13:24:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cddc3cc3024363bd27de292ae08254ed57008a37a23f778d222b13ce0fbb4c7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `defend-wp-firewall-debug.php:74` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/defend-wp-firewall-debug.php
+++ b/defend-wp-firewall-debug.php
@@ -74 +74 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 return file_put_contents( DEFEND_WP_FIREWALL_WP_CONTENT_DIR . '/defend-wp-firewall-logs.txt', "\n -----$key------------$usr_time --- " . microtime( true ) . '  ----- ' . var_export( $value, true ) . "\n", FILE_APPEND ); // This will be used only for internal debugging
```

### 🟢 PATH_TRAVERSAL — `defend-wp-firewall-debug.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/defend-wp-firewall-debug.php
+++ b/defend-wp-firewall-debug.php
@@ -80 +80 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 return file_put_contents( DEFEND_WP_FIREWALL_WP_CONTENT_DIR . '/defend-wp-firewall-logs.txt', "\n -----$key------- " . var_export( $value, true ) . "\n", FILE_APPEND );// This will be used only for internal debugging
```

### 🟢 PATH_TRAVERSAL — `defend-wp-firewall-debug.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/defend-wp-firewall-debug.php
+++ b/defend-wp-firewall-debug.php
@@ -84 +84 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 file_put_contents( DEFEND_WP_FIREWALL_WP_CONTENT_DIR . '/defend-wp-firewall-logs.txt', "\n -----$key---------- --- " . microtime( true ) . '  ------ ' . var_export( serialize( $value ), true ) . "\n", FILE_APPEND );// This will be used only for internal debugging
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-defend-wp-firewall-service.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:firewall_sync_ptc`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler check_send_ptc_update() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-defend-wp-firewall-service.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:firewall_sync_ptc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax check_send_ptc_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `functions/firewall-functions.php:907` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/firewall-functions.php
+++ b/functions/firewall-functions.php
@@ -907 +907 @@
+		// FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
 		$raw_post = file_get_contents( 'php://input' );
```

### ⚫ LFI — `functions/firewall-functions.php:1016` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/firewall-functions.php
+++ b/functions/firewall-functions.php
@@ -1016 +1016 @@
+			// FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
 			$raw_post = file_get_contents( 'php://input' );
```

### ⚫ LFI — `functions/firewall-functions.php:1085` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/firewall-functions.php
+++ b/functions/firewall-functions.php
@@ -1085 +1085 @@
+			// FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
 			$raw_post = file_get_contents( 'php://input' );
```

### ⚫ LFI — `functions/firewall-functions.php:1166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/firewall-functions.php
+++ b/functions/firewall-functions.php
@@ -1166 +1166 @@
+			// FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
 			$raw_post = file_get_contents( 'php://input' );
```

### ⚫ LFI — `functions/whitelist-functions.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions/whitelist-functions.php
+++ b/functions/whitelist-functions.php
@@ -363 +363 @@
+		// FIX: use an allowlist; validate_file($post_data_local) and restrict to a known base dir
 		$post_data_local = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-defend-wp-firewall-logs.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-defend-wp-firewall-logs.php
+++ b/includes/class-defend-wp-firewall-logs.php
@@ -36 +36 @@
+			// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 			$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          defend-wp-firewall
Version:         1.1.6
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      return file_put_contents( DEFEND_WP_FIREWALL_WP_CONTENT_DIR . '/defend-wp-firewa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
