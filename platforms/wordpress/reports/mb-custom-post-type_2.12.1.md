# Vulnerability Scan Report — `mb-custom-post-type` v2.12.1

- Generated: 2026-07-22 10:20:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35c81e121b1eda7e7f251189d062907b72cb987e478a4543d0584d3be995d0f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `src/Abilities/PostTypeAbilities.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $input)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Abilities/PostTypeAbilities.php
+++ b/src/Abilities/PostTypeAbilities.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($input['include']) and restrict to a known base dir
 if ( ! empty( $input['include'] ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mbcpt_migrate_post_types`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_post_types() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mbcpt_migrate_taxonomies`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_taxonomies() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/Import.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Import.php
+++ b/src/Import.php
@@ -57 +57 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data   = file_get_contents( sanitize_text_field( $_FILES['mbcpt_file']['tmp_name'] ) ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          mb-custom-post-type
Version:         2.12.1
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      if ( ! empty( $input['include'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
