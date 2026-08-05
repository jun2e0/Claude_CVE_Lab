#!/usr/bin/env python
"""Ruling on the recurring YITH plugin-fw metabox authz candidate.

The earlier ruling (R33) dismissed it as "admin settings nonce", which does not
survive reading the handler: save_toggle_element()'s elseif branch really does
delete_post_meta($post_id, $field_id) with BOTH values attacker-chosen and no
current_user_can('edit_post', $post_id). What actually makes it unreachable in
THIS plugin is registration, not the guard - so record that, because the
framework defect is still live wherever a YITH plugin does instantiate a metabox.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

REASON = (
    "Not reachable in yith-woocommerce-catalog-mode 2.57.0: the action is registered inside "
    "YIT_Metabox::init() (plugin-fw/includes/class-yit-metabox.php:86), and this plugin never "
    "instantiates a metabox (no yit_metabox()->init() anywhere in includes/), so "
    "wp_ajax_yith_plugin_fw_save_toggle_element_metabox is never added. "
    "BUT do not carry the old R33 reason ('admin settings nonce') forward - it is wrong about the "
    "handler. save_toggle_element() (line 492) checks only wp_verify_nonce(metaboxes-fields-nonce) "
    "and absint(post_ID); its elseif branch runs delete_post_meta($post_id, $field_id) with BOTH "
    "the post id and the meta key taken from the request and NO current_user_can('edit_post', $post_id). "
    "The nonce is printed by plugin-fw/templates/metaboxes/tab.php inside the post-edit metabox, so "
    "any user who can open one screen that renders a YITH metabox can delete arbitrary post meta "
    "(e.g. _price, _stock, _thumbnail_id) on ANY post, including posts they cannot edit. "
    "LEAD: re-check this in the YITH plugins that DO call yit_metabox()->init() - "
    "yith-woocommerce-wishlist / -compare / -frequently-bought-together are already in the KB with "
    "the same candidate and were closed on the same shallow reason."
)

print(kb.mark_manual_fp(
    "yith-woocommerce-catalog-mode",
    "plugin-fw/includes/class-yit-metabox.php",
    86,
    REASON,
))
