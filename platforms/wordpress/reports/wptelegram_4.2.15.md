# Vulnerability Scan Report — `wptelegram` v4.2.15

- Generated: 2026-08-06 09:05:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7f7e7143a28646a2aaa52137eca3ed69eb132134f7bd1d7191a50f6da2a8ca6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `modules/p2tg/restApi/RulesController.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $param/$search)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -159 +159 @@
+				// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 				$options = self::get_author_list( $search, $include );
```

### 🟠 LFI — `modules/p2tg/restApi/RulesController.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $param/$search)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -169 +169 @@
+					// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 					$options = self::get_term_list( $taxonomy, $search, $include );
```

### 🟠 LFI — `modules/p2tg/restApi/RulesController.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $param/$search)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -175 +175 @@
+		// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 		return apply_filters( 'wptelegram_p2tg_rule_values', $options, $param, $search, $include );
```

### ⚪ LFI — `modules/p2tg/restApi/RulesController.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -99 +99 @@
+	// FIX: use an allowlist; validate_file($param) and restrict to a known base dir
 	public static function get_rule_values( $param, $search = '', $include = [] ) {
```

### ⚪ LFI — `modules/p2tg/restApi/RulesController.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -186 +186 @@
+	// FIX: use an allowlist; validate_file($search) and restrict to a known base dir
 	public static function get_author_list( $search, $include = [] ) {
```

### ⚪ LFI — `modules/p2tg/restApi/RulesController.php:220` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/restApi/RulesController.php
+++ b/modules/p2tg/restApi/RulesController.php
@@ -220 +220 @@
+	// FIX: use an allowlist; validate_file($taxonomy) and restrict to a known base dir
 	public static function get_term_list( $taxonomy, $search, $include = [] ) {
```

### 🔶 PHP_OBJECT_INJECTION — `includes/Upgrade.php:392` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `modules/p2tg/PostSender.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/p2tg/PostSender.php
+++ b/modules/p2tg/PostSender.php
@@ -143 +143 @@
+			// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 			$raw_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wptelegram
Version:         4.2.15
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $options = self::get_author_list( $search, $include );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
