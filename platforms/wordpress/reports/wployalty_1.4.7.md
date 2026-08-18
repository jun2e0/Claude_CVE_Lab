# Vulnerability Scan Report — `wployalty` v1.4.7

- Generated: 2026-08-18 05:26:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b97194ad30b067896cd7b128fec47c045c20d56d320d430132d10708a03fa66b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `App/Apps/PointExpiry/App/Controllers/Base.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/App/Apps/PointExpiry/App/Controllers/Base.php
+++ b/App/Apps/PointExpiry/App/Controllers/Base.php
@@ -385 +385 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $key, $data, true );
```

### 🔶 PHP_OBJECT_INJECTION — `App/Helpers/EarnCampaign.php:494` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=usage_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `App/Controllers/Admin/Labels.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler getPluginLabels is [NO-GUARD | HIGH] with guard=wp_ajax_wlr_get_labels and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `App/Controllers/Site/Main.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler applyReward is [NO-GUARD | HIGH] with guard=wp_ajax_wlr_apply_reward and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `App/Controllers/Site/Main.php:513` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler revokeCoupon is [NO-GUARD | HIGH] with guard=wp_ajax_wlr_revoke_coupon and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `App/Apps/PointExpiry/App/Helpers/Input.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/App/Apps/PointExpiry/App/Helpers/Input.php
+++ b/App/Apps/PointExpiry/App/Helpers/Input.php
@@ -456 +456 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			isset( $this->_raw_input_stream ) or $this->_raw_input_stream = file_get_contents( 'php://input' );
```

### ⚫ LFI — `App/Helpers/Input.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/App/Helpers/Input.php
+++ b/App/Helpers/Input.php
@@ -566 +566 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			isset( $this->_raw_input_stream ) or $this->_raw_input_stream = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wployalty
Version:         1.4.7
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      update_option( $key, $data, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
