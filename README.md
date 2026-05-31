# WHMCS Turnstile Captcha
Enables Cloudflare's [Turnstile](https://www.cloudflare.com/products/turnstile/) Captcha service in abandonware WHMCS. *This is currently a proof-of-concept, please report issues.*

![](https://github.com/hybula/whmcs-turnstile/assets/8611981/a4a11d07-ecaa-4f98-b461-13534222fd35)

### Introduction
By default WHMCS offers two types of captchas, the built-in-easily-cracked GD based captcha and the easily-cracked-privacy-violating reCAPTCHA by Google.
Because WHMCS fails to maintain their product, we developed this simple to use hook which enables Turnstile while completely bypassing WHMCS' logic.

Please note that this implementation required some filthy JS query code to make it work, because WHMCS is a complete mess: in some pages they used HTML buttons for forms, on other pages they used input submits, with or without IDs, inside divs, without divs, no use of IDs. Meaning that there was no streamlined way to do this clean and proper. Here are some awkward examples:
```HTML
<input class="btn btn-lg btn-primary" type="submit" value="Register">
<button id="login" type="submit" class="btn btn-primary">Login</button>
<button type="submit" name="validatepromo" class="btn btn-block btn-default" value="Validate Code">Validate Code</button>
<button type="submit" class="btn btn-primary">Send Message</button>
<a href="/cart.php?a=checkout&amp;e=false" class="btn btn-success btn-lg btn-checkout disabled" id="checkout">Checkout</a>
```

### Features
- Enables Turnstile captcha on login, register, checkout, ticket, contact pages.
- Support for themes (auto/dark/light).
- Ability to disable credits and have it fully white labeled.
- Ability to exclude captcha when client is logged in.

### Requirements
- PHP 8.x (tested on 8.1.27)
- WHMCS 8.x / 9.x (tested on 8.9.0 and 9.0.2 compatible)

### Installation
1. Download the latest release and unzip it in the root of your WHMCS installation, make sure the hook file is placed in `includes/hooks`.
2. Get your Turnstile Site Key and Secret Key from your Cloudflare dashboard.
3. Edit and add the following settings in your `configuration.php` using the guarded `define()` pattern (prevents constant redefinition errors if the hook is loaded multiple times or under WHMCS 9.0.2+):
```php
if (!defined('hybulaTurnstileEnabled')) {
    define('hybulaTurnstileEnabled', true);
    define('hybulaTurnstileCredits', true);
    define('hybulaTurnstileExcludeLogin', true);
    define('hybulaTurnstileSite', '');
    define('hybulaTurnstileSecret', '');
    define('hybulaTurnstileTheme', 'auto');
    define('hybulaTurnstileError', 'Something went wrong with your captcha challenge!');
    define('hybulaTurnstileLocations', ['login', 'register', 'checkout', 'ticket', 'contact', 'reset']);
}
```
The hook includes an early return guard: if `hybulaTurnstileEnabled` is not defined, the hook exits gracefully without referencing any constants. This fixes critical constant redefinition issues (#24) identified in the code review (t_5cb30d09).

Final notes: Due to some limitations, the captcha will **NOT** be shown when there is an active admin session. If you want to test it, open up your WHMCS in a private window.

### Contribute
Contributions are welcome in a form of a pull request (PR).

### Sponsored
This project is developed and sponsored by [Hybula B.V.](https://www.hybula.com/)
<p>
  <a href="https://www.hybula.com/">
    <img src="https://www.hybula.com/assets/hybula/logo/logo-primary.svg" height="40px">
  </a>
</p>

### License
```Apache License, Version 2.0 and the Commons Clause Restriction```

### Security Hardening (v1.1+)

This release addresses the remaining items from the t_5cb30d09 code review (issues 6,8,9,12):

- **Configurable endpoint, timeouts and retry policy** — The following constants can now be defined in `configuration.php` (with secure defaults):
  ```php
  define('hybulaTurnstileEndpoint', 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
  define('hybulaTurnstileConnectTimeout', 10);
  define('hybulaTurnstileTimeout', 30);
  define('hybulaTurnstileMaxRetries', 3);
  ```
- **Comprehensive failure logging** — All verification failures (curl errors, JSON decode, non-success responses, invalid tokens) are logged via WHMCS `logActivity()` including client IP and attempt count.
- **Input sanitization** — `$_POST['cf-turnstile-response']` is validated for length (50-2048) and character allow-list (`[A-Za-z0-9_-]`) before any processing.
- **PHPDoc + security comments** — All security-critical functions have detailed PHPDoc and inline comments explaining fail-closed behavior, SSRF mitigations and retry logic.
- **Fail-closed verification with retries** — The `hybulaTurnstileVerify()` helper only returns true on explicit `success=true` from Cloudflare. Network/JSON errors trigger retries (with backoff); explicit failure is terminal. SSL verification and redirect following disabled.

No raw `$_POST` usage remains for the token; `JSON_THROW_ON_ERROR` is enforced.
