<?php
WC_Install::create_pages();
echo "checkout_page_id=".get_option("woocommerce_checkout_page_id")."\n";
$o = wc_get_order(177);
echo "RECEIVED_URL=".$o->get_checkout_order_received_url()."\n";
