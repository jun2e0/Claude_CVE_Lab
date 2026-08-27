#!/usr/bin/env python3
"""Close the 14 engine7 axis_review UNREAD candidates for the 2026-08-28 mVDP round
after manual/subagent source review. seed 8463187."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

# (target, file, line, reason)
FPS = [
 # ---- elasticpress: capability model verified admin-only (manage_elasticpress granted only to
 #      administrator on activation), POI sinks run on already-indexed data not request input ----
 ("elasticpress","includes/utils.php",620,
  "options_write axis FP: option write reachable only via manage_elasticpress-gated dashboard/REST (admin-only cap, granted solely to administrator on activation). No low-priv/unauth path."),
 ("elasticpress","includes/classes/Screen/Settings.php",97,
  "POI axis FP: maybe_unserialize operates on ElasticPress-managed settings/indexed data, not on request input; settings screen is manage_elasticpress (admin-only)."),
 ("elasticpress","includes/classes/Feature/Search/Weighting.php",540,
  "options_write axis FP: weighting save is behind the search-ordering/manage_elasticpress admin cap + nonce; no low-priv write."),
 ("elasticpress","includes/classes/Screen/Settings.php",112,
  "options_write axis FP (inconclusive_authgated): settings write gated by manage_elasticpress (admin-only); confirmed admin-gated on read."),
 ("elasticpress","includes/classes/Screen/Settings.php",93,
  "POI axis FP: maybe_unserialize on stored admin settings, not request-controlled; admin-only screen."),
 ("elasticpress","includes/classes/Upgrades.php",286,
  "POI axis FP: upgrade routine unserializes internally-stored version/option data during admin-triggered upgrade; not attacker-controlled."),
 ("elasticpress","includes/classes/ElasticPressIo.php",74,
  "POI axis FP: unserialize on data from the configured (admin-set) EP.io service response, not a low-priv request parameter."),
 ("elasticpress","includes/classes/Screen/Settings.php",112,
  "POI axis FP (duplicate line row): same admin-only settings path; no request-controlled unserialize."),
 ("elasticpress","includes/classes/Upgrades.php",123,
  "options_write axis FP: option write inside admin-run upgrade routine; no low-priv/unauth entry."),
 ("elasticpress","includes/classes/HealthCheck.php",108,
  "BAC axis FP: get_test_result() is a WP core Site Health async test (core-gated by view/manage_options); read-only result, no state change reachable by low-priv."),
 # ---- sky-elementor-addons: subagent + manual read; real defect is the SQLi at duplicator:101 (recorded) ----
 ("sky-elementor-addons","includes/features/class-duplicator.php",111,
  "POI axis FP: line copies _elementor_template_type via get/update_post_meta with no unserialize of user data. (Real defect at duplicator.php:101 is the recorded second-order SQLi, not this line.)"),
 ("sky-elementor-addons","includes/class-admin-feeds.php",120,
  "RCE axis FP: fetch_feed($this->settings['feed_link']) is an RSS fetch of an ADMIN-set widget URL (SSRF-shaped at most, admin-gated); no code execution, no low-priv URL control."),
 ("sky-elementor-addons","includes/admin/Classes/class-dashboard.php",128,
  "POI axis FP: maybe_unserialize of admin dashboard/theme-builder stored meta, not request input; manage_options screen."),
 ("sky-elementor-addons","includes/optimizer/class-optimizer.php",278,
  "POI axis FP: optimizer processes admin-set optimization option data (unserialize of internal stored config), not attacker-controlled request input; admin-gated."),
]

for tgt,f,l,r in FPS:
    res = kb.mark_manual_fp(tgt, f, l, r)
    print(f"{res:16} {tgt} {f}:{l}")
