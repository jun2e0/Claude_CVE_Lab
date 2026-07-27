<?php
$o = wc_get_order(189);
echo "URL=".$o->get_checkout_order_received_url()."\n";
echo "verify_known_shoppers=".var_export(apply_filters("woocommerce_order_received_verify_known_shoppers", true),true)."\n";
