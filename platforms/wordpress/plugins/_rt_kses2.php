<?php
$typed = '</style><script>X</script>';
$ser   = serialize_block_attributes(array('id'=>'a','sbStyle'=>$typed));   // editor form with \u00XX
$comment = '<!-- wp:paragraph ' . $ser . ' -->';

echo "SER fragment:            $ser\n";
echo "kses_post(SER fragment): " . wp_kses_post($ser) . "\n";
echo "kses_post(full comment): " . wp_kses_post($comment) . "\n\n";

// Does an unfiltered_html user (editor/admin) keep it? Simulate by bypassing kses (that's what unfiltered_html does).
echo "unfiltered_html path stores raw (no kses): sbStyle would be: $ser  => survives, decodes at render\n";

// Confirm parse_blocks decode of the UNFILTERED stored comment
$b = parse_blocks($comment);
echo "parse_blocks(unfiltered) sbStyle: " . $b[0]['attrs']['sbStyle'] . "\n";
