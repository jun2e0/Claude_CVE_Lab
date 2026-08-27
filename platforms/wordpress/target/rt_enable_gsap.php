<?php
update_option('plugin_options', array('gsap_options' => '1'));
echo 'GSAP enabled: ' . json_encode(get_option('plugin_options'));
