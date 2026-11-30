// Only tokenize bytes received on stdin. Never load wp-config.php or plugins.
$pw = rtrim((string)fgets(STDIN, 256), "\r\n");
if (!preg_match('/\A[0-9a-f]{64}\z/D', $pw)) exit(1);
$source = stream_get_contents(STDIN, 1048577);
if (strlen($source) > 1048576) exit(1);
$tokens = [];
foreach (token_get_all($source, TOKEN_PARSE) as $token) {
    if (is_array($token)) {
        if (in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) continue;
    } else {
        $token = [null, $token];
    }
    $tokens[] = $token;
}
$values = ['DB_NAME' => ['app'], 'DB_USER' => ['rustpanel'],
    'DB_HOST' => ['db', 'db:3306'], 'DB_PASSWORD' => [$pw]];
$seen = [];
for ($i = 0; $i + 5 < count($tokens); $i++) {
    [$call, $open, $key, $comma, $value, $close] = array_slice($tokens, $i, 6);
    if ($call[0] !== T_STRING || strcasecmp($call[1], 'define') || $open[1] !== '(' ||
        $key[0] !== T_CONSTANT_ENCAPSED_STRING) continue;
    $field = substr($key[1], 1, -1);
    if (!array_key_exists($field, $values)) continue;
    if (isset($seen[$field]) || $comma[1] !== ',' || $value[0] !== T_CONSTANT_ENCAPSED_STRING ||
        $close[1] !== ')' || !in_array(substr($value[1], 1, -1), $values[$field], true)) exit(1);
    $seen[$field] = true;
}
exit(count($seen) === count($values) ? 0 : 1);
