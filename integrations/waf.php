<?php
// WAF 服务端接入（PHP）· base=https://waf.example.com
// 放在站点入口最前：require __DIR__.'/waf.php';
if (!function_exists('waf_check')) {
  define('WAF_BASE', 'https://waf.example.com');
  define('WAF_SITE_KEY', 'pk_live_LG57KEVPmW3STIMPltLlvQlMM6EBHY_o');
  define('WAF_TIMEOUT_MS', 800);
  define('WAF_FAIL_OPEN', true); // 与 config api.fail_mode 对应
  function waf_check() {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $url = WAF_BASE . '/decision?site=' . urlencode($_SERVER['HTTP_HOST'] ?? 'shop.example.com')
         . '&ip=' . urlencode($ip) . '&ua=' . urlencode($_SERVER['HTTP_USER_AGENT'] ?? '');
    $ch = curl_init($url);
    curl_setopt_array($ch, [
      CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT_MS => WAF_TIMEOUT_MS,
      CURLOPT_HTTPHEADER => ['X-WAF-Site-Key: ' . WAF_SITE_KEY],
    ]);
    $body = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($body === false || $code >= 500) { return WAF_FAIL_OPEN ? true : false; }
    $d = json_decode($body, true);
    if (!$d) { return WAF_FAIL_OPEN ? true : false; }
    if (($d['action'] ?? 'PASS') === 'PASS') return true;
    if (($d['action'] ?? '') === 'BLOCK') { http_response_code(403); exit('Access denied by WAF.'); }
    if (($d['action'] ?? '') === 'CHALLENGE') {
      $url = $d['challenge_url'] ?? (WAF_BASE . '/challenge');
      header('Location: ' . $url, true, 302); exit;
    }
    return true;
  }
  waf_check();
}
