# Vulnerability Scan Report — `sheets-to-wp-table-live-sync` v3.24.2

- Generated: 2026-07-29 00:03:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `533e9998310ee8632ecd3ef7fa9ae22bf6cb0b4322dc580f7c36b6c3e1856b3e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `app/Ajax/Tables.php:729` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/Tables.php
+++ b/app/Ajax/Tables.php
@@ -729 +729 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings   = null !== $settings ? $settings : unserialize( $table['table_settings'] ); // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Ajax/Tables.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gswpts_ud_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_name() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Ajax/Tabs.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gswpts_ud_tab`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_name() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `app/Ajax/Tables.php:490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/Tables.php
+++ b/app/Ajax/Tables.php
@@ -490 +490 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings   = null !== $settings ? $settings : unserialize( $table['table_settings'] ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          sheets-to-wp-table-live-sync
Version:         3.24.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $settings   = null !== $settings ? $settings : unserialize( $table['table_settin
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
