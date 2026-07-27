<?php
$o = wc_get_order(177);
echo "STATUS=".$o->get_status()."\n";
echo "PM=".$o->get_payment_method()."\n";
echo "TOTAL=".$o->get_total()."\n";
echo "IS_PAID=".($o->is_paid() ? "yes":"no")."\n";
echo "STOCK_REDUCED=".($o->get_data_store()->get_stock_reduced($o->get_id()) ? "yes":"no")."\n";
foreach ($o->get_customer_order_notes() as $note) { echo "NOTE=".$note->comment_content."\n"; }
