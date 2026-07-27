<?php
$o = wc_get_order(175);
echo "STATUS=".$o->get_status()."\n";
echo "PM=".$o->get_payment_method()."\n";
echo "PM_TITLE=".$o->get_payment_method_title()."\n";
$g = WC_Payment_Gateways::instance()->payment_gateways();
echo "COD_LOADED=".(isset($g["cod"]) ? "yes":"no")."\n";
echo "COD_ENABLED=".(isset($g["cod"]) ? $g["cod"]->enabled : "-")."\n";
$avail = WC()->payment_gateways()->get_available_payment_gateways();
echo "COD_AVAILABLE=".(isset($avail["cod"])?"yes":"no")."\n";
foreach ($o->get_order_notes ?? [] as $x) {}
