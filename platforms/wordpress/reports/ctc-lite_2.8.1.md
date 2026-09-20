# Vulnerability Scan Report — `ctc-lite` v2.8.1

- Generated: 2026-09-20 03:20:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d7ba814b2f56654ce2037057d0932d3275b29e7c67c4db1aa827d883df006dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/ctcl-html.php:680` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/ctcl-html.php
+++ b/classes/ctcl-html.php
@@ -680 +680 @@
+ // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
  <a href="?page=ctclAdminPanel&tab=info&sub_tab=<?=$key?>" class="nav-tab <?php echo $activeSubTab == $key ? 'nav-tab-active' : ''; ?> "><span class="dashicons <?=$icon?>"></span><?=$val['title']?></a>
```

### 🟠 XSS — `classes/ctcl-html.php:685` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/ctcl-html.php
+++ b/classes/ctcl-html.php
@@ -685 +685 @@
+// FIX: esc_html( $reversed[$activeSubTab] )   /* or esc_attr / wp_kses_post depending on context */
 echo $reversed[$activeSubTab]['html'];
```

### 🟠 XSS — `classes/ctcl-processing.php:14` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/ctcl-processing.php
+++ b/classes/ctcl-processing.php
@@ -14 +14 @@
+       // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
        echo  $this->sendConfirmationEmail( sanitize_email($_POST['email']),$subject,$emailBody);
```

### 🟠 CONTENT_DELETE — `classes/ctcl-processing.php:222` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/classes/ctcl-processing.php
+++ b/classes/ctcl-processing.php
@@ -222 +222 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $delete = $wpdb->delete($wpdb->prefix.'ctclOrders', array('orderId'=>absint($_POST['orderId'])),array('%d'));
```

### 🔶 SQL_INJECTION — `classes/ctcl-processing.php:179` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $orderId reaches an unprepared query from UNSLASHED-REQUEST in quoted context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/ctcl-processing.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler updateOrderVendorNote is [NO-GUARD | HIGH] with guard=wp_ajax_updateVendorNote and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/ctcl-processing.php:203` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler orderMarkComplete is [NO-GUARD | HIGH] with guard=wp_ajax_orderMarkComplete and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/ctcl-processing.php:220` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler cancelOrder is [NO-GUARD | HIGH] with guard=wp_ajax_cancelOrder and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/ctcl-processing.php:238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refundOrder is [NO-GUARD | HIGH] with guard=wp_ajax_refundOrder and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ctc-lite
Version:         2.8.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=ctclAdminPanel&tab=info&sub_tab=<?=$key?>" class="nav-tab <?php e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
