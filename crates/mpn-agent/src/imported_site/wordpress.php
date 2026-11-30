// Tokenize the copied configuration without evaluating site PHP. Preserve the original byte
// stream except for the four literal connection values.
$input = json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR);
$filename = '/var/www/html/wp-config.php';
if (filesize($filename) > 1048576) exit(1);
$config = file_get_contents($filename);
$tokens = token_get_all($config);
$significant = [];
$offset = 0;
$open = null;
foreach ($tokens as $token) {
    [$type, $text] = is_array($token) ? [$token[0], $token[1]] : [null, $token];
    if ($type === T_OPEN_TAG && $open === null) $open = $offset + strlen($text);
    if (!in_array($type, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
        $significant[] = [$type, $text, $offset];
    }
    $offset += strlen($text);
}
$values = ['DB_NAME' => 'app', 'DB_USER' => 'rustpanel', 'DB_PASSWORD' => $input['password'], 'DB_HOST' => 'db:3306'];
$seen = [];
$changes = [];
for ($i = 0; $i + 5 < count($significant); $i++) {
    $call = array_slice($significant, $i, 6);
    if ($call[0][0] !== T_STRING || strtolower($call[0][1]) !== 'define' ||
            $call[1][1] !== '(' || $call[2][0] !== T_CONSTANT_ENCAPSED_STRING) continue;
    $key = substr($call[2][1], 1, -1);
    if (!array_key_exists($key, $values)) continue;
    if (isset($seen[$key]) || $call[3][1] !== ',' || $call[4][0] !== T_CONSTANT_ENCAPSED_STRING ||
            $call[5][1] !== ')' || ($key === 'DB_NAME' && substr($call[4][1], 1, -1) !== $input['source_db'])) exit(1);
    $seen[$key] = true;
    $changes[] = [$call[4][2], strlen($call[4][1]), var_export($values[$key], true)];
}
if (count($seen) !== 4 || $open === null) exit(1);
usort($changes, fn($a,$b) => $b[0] <=> $a[0]);
foreach ($changes as [$at,$length,$replacement]) $config = substr_replace($config, $replacement, $at, $length);
// Reject syntactically ambiguous constructs rather than publishing a broken configuration.
token_get_all($config, TOKEN_PARSE);
$tmp = tempnam(dirname($filename), '.rp-config-');
if ($tmp === false || file_put_contents($tmp, $config) !== strlen($config) ||
        !chmod($tmp, 0600) || !rename($tmp, $filename)) exit(1);
