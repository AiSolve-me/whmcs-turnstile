# WHMCS Turnstile Captcha

Enables Cloudflare's [Turnstile](https://www.cloudflare.com/products/turnstile/) Captcha service in WHMCS via a hook. *This is a community-maintained fork; please report issues.*

### Introduction

By default WHMCS offers two types of captchas: the built-in GD-based captcha (easily bypassed) and reCAPTCHA by Google (privacy concerns, also bypassable). This hook adds Turnstile support by injecting the widget on supported pages and providing server-side verification.

**Important:** Client-side Turnstile alone is insufficient. Server-side validation via `hybulaTurnstileVerify()` is **required** to prevent bypass.

### Features
- Injects Turnstile captcha widget on: login, register, contact, ticket (submitticket), checkout (cart?a=checkout), password reset pages.
- Theme support: auto / light / dark (via `hybulaTurnstileTheme`).
- Optional credits link (via `hybulaTurnstileCredits`).
- Optional exclusion when client is already logged in (`hybulaTurnstileExcludeLogin`).
- Server-side verification helper: `hybulaTurnstileVerify(string $response, ?string $clientIp = null): bool`
- Fail-closed behavior: verification failures trigger redirect + session cleanup.
- Configurable Cloudflare endpoint, timeouts, and retry policy (with secure defaults).
- Comprehensive failure logging via WHMCS `logActivity()`.
- IP detection supporting common reverse proxies (CF-Connecting-IP, X-Real-IP, etc.).
- Guarded constant definitions to prevent redefinition errors on WHMCS 9.0.2+.

### Protected Pages (controlled by `hybulaTurnstileLocations`)
The hook activates on these pages when the corresponding location is enabled:
- `login` — index.php with username/password POST
- `register` — register.php
- `contact` — contact.php
- `ticket` — submitticket.php (with subject POST)
- `checkout` — cart.php?a=checkout
- `reset` — index.php with email POST (password reset)

### Requirements
- PHP 8.x (tested on 8.1.27)
- WHMCS 8.x / 9.x (tested on 8.9.0 and 9.0.2)

### Installation
1. Place `includes/hooks/hybula_turnstile.php` in your WHMCS root.
2. Obtain Turnstile Site Key and Secret Key from Cloudflare dashboard.
3. Add the following to `configuration.php` **before** the hook loads. Use the `if (!defined(...))` guard pattern:

```php
if (!defined('hybulaTurnstileEnabled')) {
    define('hybulaTurnstileEnabled', true);
    define('hybulaTurnstileSite', 'YOUR_SITE_KEY_HERE');
    define('hybulaTurnstileSecret', 'YOUR_SECRET_KEY_HERE');
    define('hybulaTurnstileTheme', 'auto');           // auto | light | dark
    define('hybulaTurnstileCredits', true);           // show "Captcha integration by Hybula" link
    define('hybulaTurnstileExcludeLogin', false);     // skip captcha for logged-in clients
    define('hybulaTurnstileLocations', ['login', 'register', 'checkout', 'ticket', 'contact', 'reset']);

    // Optional hardening constants (have secure defaults)
    define('hybulaTurnstileEndpoint', 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
    define('hybulaTurnstileConnectTimeout', 10);
    define('hybulaTurnstileTimeout', 30);
    define('hybulaTurnstileMaxRetries', 3);
}
```

If `hybulaTurnstileEnabled` is not defined, the hook exits early without errors.

**Note:** Captcha is hidden when an admin session is active. Test in a private/incognito window.

### Server-Side Validation Requirement

**Critical:** The JavaScript widget only provides client-side protection. To enforce the captcha you **must** ensure `hybulaTurnstileVerify()` is invoked on POST submissions.

The hook attempts to auto-protect the listed pages by calling the verifier in the POST handler. However:

- For custom forms or modified templates, you may need to manually integrate the verification call.
- The function signature: `hybulaTurnstileVerify(string $turnstileResponse, ?string $clientIp = null): bool`
- It returns `true` only on explicit Cloudflare `success=true`.
- On failure it logs the attempt and returns `false` (fail-closed).

Example manual usage in a custom handler:
```php
if (!hybulaTurnstileVerify($_POST['cf-turnstile-response'] ?? '')) {
    // handle failure (redirect, error, etc.)
}
```

### Security Warning — Captcha Bypass Risk

**If `hybulaTurnstileVerify()` is never called (or the hook's page detection misses a form), the Turnstile challenge can be completely bypassed.** An attacker can submit forms directly without solving the captcha because there is no server-side enforcement.

- Always verify that protected pages invoke the verification function.
- Monitor `logActivity()` for verification failures.
- The current implementation has no input sanitization on the token before verification (the caller comment assumes sanitization but none is performed in this hook).
- Network errors, JSON failures, and explicit `success=false` are all treated as verification failure.

Do not rely on this hook for high-security forms without additional review and testing of the verification path.

### Contribute
Contributions welcome via pull request.

### Sponsored
Developed and sponsored by [Hybula B.V.](https://www.hybula.com/)

### License
Apache License, Version 2.0 and the Commons Clause Restriction
