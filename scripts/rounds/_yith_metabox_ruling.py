#!/usr/bin/env python
"""Class-wide ruling on the YITH plugin-fw metabox toggle-element candidate.

The handler really is missing an authorization check - save_toggle_element()
(plugin-fw/includes/class-yit-metabox.php:492) verifies only the
'metaboxes-fields-nonce' nonce and absint(post_ID), and its elseif branch runs
delete_post_meta($post_id, $field_id) with both values from the request and no
current_user_can('edit_post', $post_id).

It is nevertheless UNREACHABLE, and the reason is registration context, measured
rather than reasoned (2026-07-28):

  * the action is added inside YIT_Metabox::init(), which only runs when a plugin
    instantiates a metabox;
  * of the 21 YITH plugins the KB knows, only TWO instantiate one -
    yith-woocommerce-gift-cards (guarded by `is_admin() && ! DOING_AJAX`) and
    yith-woocommerce-popup (hooked to `admin_init`);
  * `admin_init` DOES NOT FIRE on admin-ajax.php. Measured in the lab with an
    mu-plugin that reports $wp_filter membership per request kind:
        ADMIN-AJAX  logged_in=yes  admin_init did NOT fire  metabox_action=NO
        ADMIN-PAGE                 admin_init FIRED         metabox_action=YES
    and the attack request itself returns WordPress's "0" (no handler).
  * no non-YITH plugin in the local 2,716-plugin corpus bundles plugin-fw.

So the ajax endpoint the JS posts to never has a handler - the feature is dead
code in these versions, which is presumably why the missing capability check was
never noticed. Recorded as FP with the measurement, not with a guess.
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
    "UNREACHABLE - measured, not reasoned. save_toggle_element() "
    "(plugin-fw/includes/class-yit-metabox.php:492) genuinely lacks "
    "current_user_can('edit_post', $post_id) and its elseif branch does "
    "delete_post_meta($post_id, $field_id) with both values request-controlled. But the action is "
    "registered inside YIT_Metabox::init(), which only runs when a plugin instantiates a metabox. "
    "Of the 21 YITH plugins in the KB only two do: yith-woocommerce-gift-cards, which calls "
    "init_metabox() under `is_admin() && ! DOING_AJAX`, and yith-woocommerce-popup, which hooks "
    "add_metabox() to `admin_init`. Lab measurement with an mu-plugin reporting $wp_filter "
    "membership per request kind: on an AUTHENTICATED admin-ajax.php request admin_init does NOT "
    "fire and metabox_action=NO, while on an admin page admin_init fires and metabox_action=YES; "
    "the attack request returns WordPress's bare '0' (no handler). No non-YITH plugin in the local "
    "2,716-plugin corpus bundles plugin-fw. GENERAL RULE worth keeping: `admin_init` does not run "
    "on admin-ajax.php, so any wp_ajax_ handler registered from an admin_init callback is dead on "
    "the endpoint that would execute it."
)

# Every YITH plugin in the KB carrying this candidate.
TARGETS = [
    "yith-paypal-express-checkout-for-woocommerce",
    "yith-woocommerce-wishlist",
    "yith-woocommerce-compare",
    "yith-woocommerce-frequently-bought-together",
    "yith-essential-kit-for-woocommerce-1",
]

for t in TARGETS:
    for line in (86, 449, 460):
        r = kb.mark_manual_fp(t, "plugin-fw/includes/class-yit-metabox.php", line, REASON)
        if r != "not_found":
            print(f"{t}:{line} -> {r}")
