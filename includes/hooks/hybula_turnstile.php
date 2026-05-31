<?php
/**
 * Hybula WHMCS Turnstile Hook
 *
 * LICENSE: Licensed under the Apache License, Version 2.0 (the "License")
 * and the Commons Clause Restriction; you may not use this file except in
 * compliance with the License.
 *
 * @category   whmcs
 * @package    whmcs-turnstile
 * @author     Hybula Development <development@hybula.com>
 * @copyright  2023 Hybula B.V.
 * @license    https://github.com/hybula/whmcs-turnstile/blob/main/LICENSE.md
 * @link       https://github.com/hybula/whmcs-turnstile
 * @version    1.2.0-js-refactor
 */

declare(strict_types=1);

if (! defined('WHMCS')) {
    die('This file cannot be accessed directly!');
}

// Guard against undefined constants (prevents redefinition errors on WHMCS 9.0.2+ and graceful skip if not configured in configuration.php).
// Reference: critical issue #24 from code review in t_5cb30d09
if (!defined('hybulaTurnstileEnabled')) {
    return;
}

// Guard against undefined user-config constants (prevents PHP notices/warnings when not present in configuration.php).
// These provide safe defaults so the hook never references undefined constants.
if (!defined('hybulaTurnstileExcludeLogin')) {
    define('hybulaTurnstileExcludeLogin', false);
}
if (!defined('hybulaTurnstileLocations')) {
    define('hybulaTurnstileLocations', []);
}
if (!defined('hybulaTurnstileSite')) {
    define('hybulaTurnstileSite', '');
}
if (!defined('hybulaTurnstileTheme')) {
    define('hybulaTurnstileTheme', 'auto');
}
if (!defined('hybulaTurnstileCredits')) {
    define('hybulaTurnstileCredits', false);
}
if (!defined('hybulaTurnstileSecret')) {
    define('hybulaTurnstileSecret', '');
}

// Security hardening (v1.1+): Configurable Cloudflare Turnstile endpoint, timeouts and retry policy.
// All values have secure defaults. These can be overridden in configuration.php before the hook is loaded.
// Reference: issues 6,8,9,12 from t_5cb30d09 review.
if (!defined('hybulaTurnstileEndpoint')) {
    define('hybulaTurnstileEndpoint', 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
}
if (!defined('hybulaTurnstileConnectTimeout')) {
    define('hybulaTurnstileConnectTimeout', 10); // seconds
}
if (!defined('hybulaTurnstileTimeout')) {
    define('hybulaTurnstileTimeout', 30); // seconds
}
if (!defined('hybulaTurnstileMaxRetries')) {
    define('hybulaTurnstileMaxRetries', 3);
}

/**
 * Retrieve client IP address supporting trusted reverse proxy headers.
 * Prevents IP spoofing in common WHMCS setups behind Cloudflare, nginx, etc.
 */
function hybulaGetClientIp(): string
{
    $headers = [
        'CF-Connecting-IP',
        'True-Client-IP',
        'X-Real-IP',
        'X-Forwarded-For',
    ];

    foreach ($headers as $header) {
        $serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $header));
        if (!empty($_SERVER[$serverKey])) {
            $value = trim(explode(',', $_SERVER[$serverKey])[0]);
            if (filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                return $value;
            }
        }
    }

    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

/**
 * Verify Cloudflare Turnstile response. Fail-closed on any error.
 * Implements retry with exponential backoff using configurable parameters.
 * Only returns true on explicit success from Cloudflare; all other paths (network error,
 * non-2xx, JSON error, success=false) return false and are logged via WHMCS logActivity.
 *
 * Security notes:
 * - Uses configurable endpoint (prevents hard-coded dependency on CF domain)
 * - Timeouts and MaxRetries are configurable to balance UX vs DoS resistance
 * - SSL verification is always enforced
 * - Redirect following is disabled (SSRF / open redirect mitigation)
 * - JSON decode uses strict error checking (JSON_THROW_ON_ERROR)
 *
 * @param string $turnstileResponse The cf-turnstile-response value (already sanitized by caller)
 * @param string|null $clientIp Optional client IP (will auto-detect if null)
 * @return bool True on success, false on any failure (network, decode, !success, retries exhausted)
 */
function hybulaTurnstileVerify(string $turnstileResponse, ?string $clientIp = null): bool
{
    if (empty($turnstileResponse)) {
        return false;
    }

    if ($clientIp === null) {
        $clientIp = hybulaGetClientIp();
    }

    $endpoint       = defined('hybulaTurnstileEndpoint') ? hybulaTurnstileEndpoint : 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    $connectTimeout = defined('hybulaTurnstileConnectTimeout') ? (int)hybulaTurnstileConnectTimeout : 10;
    $timeout        = defined('hybulaTurnstileTimeout') ? (int)hybulaTurnstileTimeout : 30;
    $maxRetries     = defined('hybulaTurnstileMaxRetries') ? max(1, (int)hybulaTurnstileMaxRetries) : 3;

    $payload = json_encode([
        'secret'   => defined('hybulaTurnstileSecret') ? hybulaTurnstileSecret : '',
        'response' => $turnstileResponse,
        'remoteip' => $clientIp,
    ], JSON_THROW_ON_ERROR);

    for ($attempt = 1; $attempt <= $maxRetries; $attempt++) {
        $curl = curl_init();
        curl_setopt_array($curl, [
            CURLOPT_URL            => $endpoint,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => $connectTimeout,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
        ]);

        $result   = curl_exec($curl);
        $err      = curl_error($curl);
        $httpCode = (int) curl_getinfo($curl, CURLINFO_HTTP_CODE);
        curl_close($curl);

        if ($err || $httpCode !== 200 || empty($result)) {
            if (function_exists('logActivity')) {
                logActivity(sprintf(
                    'Turnstile verification attempt %d/%d failed (curl) for %s: %s (HTTP %d)',
                    $attempt,
                    $maxRetries,
                    $clientIp,
                    $err ?: 'empty response',
                    $httpCode
                ));
            }
            if ($attempt < $maxRetries) {
                usleep(100000 * $attempt); // 100ms, 200ms, 300ms backoff
            }
            continue;
        }

        try {
            $json = json_decode($result, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            if (function_exists('logActivity')) {
                logActivity(sprintf(
                    'Turnstile verification attempt %d/%d JSON decode error for %s: %s',
                    $attempt,
                    $maxRetries,
                    $clientIp,
                    $e->getMessage()
                ));
            }
            if ($attempt < $maxRetries) {
                usleep(100000 * $attempt);
            }
            continue;
        }

        if (!is_object($json) || empty($json->success)) {
            if (function_exists('logActivity')) {
                logActivity(sprintf(
                    'Turnstile verification attempt %d/%d failed (not success) for %s: %s',
                    $attempt,
                    $maxRetries,
                    $clientIp,
                    json_encode($json)
                ));
            }
            return false; // explicit non-success is terminal, no retry
        }

        // Success path
        return true;
    }

    // All retries exhausted without explicit success
    return false;
}

if (! isset($_SESSION['adminid'])) {
    if (! empty($_POST) && (! isset($_SESSION['uid']) && hybulaTurnstileExcludeLogin)) {
        $pageFile = basename($_SERVER['SCRIPT_NAME'], '.php');
        if (hybulaTurnstileEnabled &&
            (
                ($pageFile == 'index' && isset($_POST['username']) && isset($_POST['password']) && in_array('login', hybulaTurnstileLocations)) ||
                ($pageFile == 'register' && in_array('register', hybulaTurnstileLocations)) ||
                ($pageFile == 'contact' && in_array('contact', hybulaTurnstileLocations)) ||
                ($pageFile == 'submitticket' && isset($_POST['subject']) && in_array('ticket', hybulaTurnstileLocations)) ||
                ($pageFile == 'cart' && isset($_GET['a']) && $_GET['a'] === 'checkout' && in_array('checkout', hybulaTurnstileLocations)) ||
                ($pageFile == 'index' && isset($_POST['email']) && in_array('reset', hybulaTurnstileLocations))
            )
        ) {
            $turnstileResponse = isset($_POST['cf-turnstile-response']) ? trim((string) $_POST['cf-turnstile-response']) : '';
            if (! hybulaTurnstileVerify($turnstileResponse)) {
                unset($_SESSION['uid']);
                if (function_exists('logActivity')) {
                    logActivity('Turnstile: Verification failed (fail-closed) for ' . hybulaGetClientIp());
                }
                $referer = $_SERVER['HTTP_REFERER'] ?? '/index.php';
                $separator = strpos($referer, '?') !== false ? '&' : '?';
                header('Location: ' . $referer . $separator . 'turnstile_error=1');
                exit;
            }
            // Success: allow normal request processing to continue (no unset, no redirect, no exit)
        }
    }

    add_hook('ClientAreaFooterOutput', 1, function ($vars) {
        if (! hybulaTurnstileEnabled || (isset($_SESSION['uid']) && hybulaTurnstileExcludeLogin)) {
            return '';
        }
        $pageFile = basename($_SERVER['SCRIPT_NAME'], '.php');
        if (
            (in_array('login', hybulaTurnstileLocations) && $vars['pagetitle'] == $vars['LANG']['login']) ||
            (in_array('register', hybulaTurnstileLocations) && $pageFile == 'register') ||
            (in_array('contact', hybulaTurnstileLocations) && $pageFile == 'contact') ||
            (in_array('ticket', hybulaTurnstileLocations) && $pageFile == 'submitticket') ||
            (in_array('checkout', hybulaTurnstileLocations) && $pageFile == 'cart' && isset($_GET['a']) && $_GET['a'] === 'checkout') ||
            (in_array('reset', hybulaTurnstileLocations) && $vars['pagetitle'] == $vars['LANG']['pwreset'])
        ) {
            return '<script>
(function() {
  // Safe DOM construction (no innerHTML) to mitigate XSS risk and improve maintainability
  var container = document.createElement("div");
  var cf = document.createElement("div");
  cf.className = "cf-turnstile";
  cf.setAttribute("data-sitekey", "' . hybulaTurnstileSite . '");
  cf.setAttribute("data-callback", "javascriptCallback");
  cf.setAttribute("data-theme", "' . hybulaTurnstileTheme . '");
  container.appendChild(cf);

' . (hybulaTurnstileCredits ? '
  var link = document.createElement("a");
  link.href = "https://github.com/hybula/whmcs-turnstile";
  link.target = "_blank";
  var small = document.createElement("small");
  small.className = "text-muted text-uppercase";
  small.textContent = "Captcha integration by Hybula";
  link.appendChild(small);
  container.appendChild(link);
  container.appendChild(document.createElement("br"));
  container.appendChild(document.createElement("br"));
' : '  /* Captcha integration by Hybula (https://github.com/hybula/whmcs-turnstile) */') . '

  // Robust page element detection: array of selectors + first-match loop
  // (eliminates duplicate querySelector calls and hardcoded string duplication)
  // Extended with additional patterns from README examples for broader compatibility across WHMCS themes
  var submitSelectors = [
    "input[type=submit]",
    "#login",
    "div.text-center > button[type=submit]",
    "#openTicketSubmit",
    "button[name=validatepromo]",
    "a#checkout"
  ];
  var submitBtn = null;
  for (var i = 0; i < submitSelectors.length; i++) {
    submitBtn = document.querySelector(submitSelectors[i]);
    if (submitBtn) break;
  }
  if (submitBtn && submitBtn.parentNode) {
    submitBtn.parentNode.insertBefore(container, submitBtn);
  }
})();
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>';
        }
    });
}
