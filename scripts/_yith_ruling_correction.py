#!/usr/bin/env python
"""Correct the YITH plugin-fw metabox rulings I closed with a wrong justification.

Earlier I closed these as unreachable partly because "admin_init does not fire on
admin-ajax.php". That is FALSE (measured: it does). The conclusion still holds for
the five plugins below, but for the OTHER half of the reason - they never
instantiate a YIT_Metabox, so YIT_Metabox::init() never runs and the action is
never added. Rewrite the reason so nobody inherits the wrong fact, and point at the
confirmed finding in yith-woocommerce-popup, which DOES instantiate one.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb, config  # noqa: E402

CORRECTED = (
    "UNREACHABLE IN THIS PLUGIN - corrected reason (2026-07-29). "
    "The defect in plugin-fw is REAL and is now CONFIRMED elsewhere: "
    "YIT_Metabox::save_toggle_element() (class-yit-metabox.php:492) checks only the "
    "metaboxes-fields-nonce and absint(post_ID), and its elseif branch runs "
    "delete_post_meta($post_id, $field_id) with both values request-controlled and no "
    "current_user_can('edit_post', $post_id). See KB 91f3bf69d8bf378c: a CONTRIBUTOR deleted "
    "_price/_thumbnail_id from admin-owned posts in yith-woocommerce-popup 1.57.0. "
    "What makes it unreachable HERE is only this: the handler is registered inside "
    "YIT_Metabox::init(), and this plugin never instantiates a metabox (no yit_metabox()/"
    "YIT_Metabox() call outside plugin-fw itself), so init() never runs. "
    "IGNORE the earlier justification on this record if you saw it: it claimed admin_init does "
    "not fire on admin-ajax.php. It does - measured with a request-tagged $wp_filter probe at "
    "shutdown. That claim came from inspecting $wp_filter at wp_loaded (which runs BEFORE "
    "admin_init) plus an untagged log whose lines I attributed to the wrong request."
)

TARGETS = [
    "yith-paypal-express-checkout-for-woocommerce",
    "yith-woocommerce-wishlist",
    "yith-woocommerce-compare",
    "yith-woocommerce-frequently-bought-together",
    "yith-essential-kit-for-woocommerce-1",
    "yith-woocommerce-catalog-mode",
]

fixed = 0
for path in sorted(config.KNOWLEDGE_DIR.joinpath("failed").glob("*.json")):
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        continue
    if rec.get("target") not in TARGETS:
        continue
    if "class-yit-metabox.php" not in (rec.get("file") or ""):
        continue
    rec["manual_review"] = CORRECTED
    rec["rationale"] = CORRECTED
    rec.setdefault("history", []).append({
        "at": kb._now(), "engine": "manual", "verdict": "false_positive_reason_corrected",
        "evidence": CORRECTED,
    })
    path.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"corrected {rec['target']} {rec['file']}:{rec['line']}")
    fixed += 1

print(f"{fixed} record(s) corrected")
