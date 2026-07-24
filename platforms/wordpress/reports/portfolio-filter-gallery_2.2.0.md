# Vulnerability Scan Report — `portfolio-filter-gallery` v2.2.0

- Generated: 2026-07-24 07:23:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69a2faac7753507f2cc077833da524bbffd98e56412c53b8cb1e8073f7e86574`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 15 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_add_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax add_filter() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_delete_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_filter() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_update_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_filter() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_reorder_filters`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax reorder_filters() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_update_filter_parent`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_filter_parent() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_update_filter_color`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_filter_color() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_update_filter_slug`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_filter_slug() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_delete_all_filters`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_all_filters() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_upload_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upload_images() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_remove_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax remove_image() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_reorder_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax reorder_images() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_update_image`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_image() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_duplicate_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax duplicate_gallery() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_force_remigrate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax force_remigrate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pfg-ajax-handler.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pfg_upload_dropped_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upload_dropped_files() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portfolio-filter-gallery
Version:         2.2.0
Finding:         broken_access_control via authed-ajax:pfg_add_filter
Status:          authz_review
Candidates:      15  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pfg_add_filter -> add_filter()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
