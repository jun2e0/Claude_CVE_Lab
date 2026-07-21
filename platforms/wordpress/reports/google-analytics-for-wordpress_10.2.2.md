# Vulnerability Scan Report — `google-analytics-for-wordpress` v10.2.2

- Generated: 2026-07-17 02:31:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55cd0f5b52964a8e7b8d27ce67ae0095403a0b7a3dcc9aa5ea8429f03b17e6df`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/ai-charlie-ajax.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/ai-charlie-ajax.php
+++ b/includes/admin/ai-charlie-ajax.php
@@ -194 +194 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $row->cache_value );
```

### 🟡 XSS — `includes/frontend/frontend.php:580` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/frontend.php
+++ b/includes/frontend/frontend.php
@@ -580 +580 @@
+// FIX: esc_html( $filtered_options )   /* or esc_attr / wp_kses_post depending on context */
 printf( "var MonsterInsightsExcludeQuery = %s;\n", wp_json_encode( $filtered_options ) );
```

### 🔵 LFI — `includes/admin/routes.php:1072` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/routes.php
+++ b/includes/admin/routes.php
@@ -1072 +1072 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = file_get_contents( $import_file['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          google-analytics-for-wordpress
Version:         10.2.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $data = maybe_unserialize( $row->cache_value );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
