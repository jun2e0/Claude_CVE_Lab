# Vulnerability Scan Report — `auction-feed` v1.1.4

- Generated: 2026-07-17 17:46:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c1482003b42cccfaa70a542532896617460a259604ed535477b784c4651ab0a6`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `auction-feed.php:598` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/auction-feed.php
+++ b/auction-feed.php
@@ -598 +598 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '  <input type="hidden" name="website" id="website" value="' . $_SERVER['SERVER_NAME'] . '">' . PHP_EOL;
```

### 🟡 LFI — `auction-feed.php:846` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/auction-feed.php
+++ b/auction-feed.php
@@ -846 +846 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = fopen($url, 'r');
```

---

```
======================================
Round Summary

Target:          auction-feed
Version:         1.1.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '  <input type="hidden" name="website" id="website" value="' . $_SERVER['SE
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
