# JvMTECH.NeosHardening Package for Neos CMS #
[![Latest Stable Version](https://poser.pugx.org/jvmtech/neos-hardening/v/stable)](https://packagist.org/packages/jvmtech/neos-hardening)
[![License](https://poser.pugx.org/jvmtech/neos-hardening/license)](https://packagist.org/packages/jvmtech/neos-hardening)

Harden request headers, login interface and passwords to increase backend security. 

## Installation
```
composer require jvmtech/neos-hardening
```

## Active by default

- Remove Neos version info from request headers *
- Set min password strength requirements

## Optional features

- Change the default login url "/neos" to something like "/neos-random-suffix" *:
  ```
  JvMTECH:
    NeosHardening:
      loginUri: 'neos-random-suffix'
  ```
- Replace the dynamic login url check with a custom RegEx (not needed if you just replace `loginUri`):
  ```
  JvMTECH:
    NeosHardening:
      loginUriRegex: '/^(neos)?($|\/)/'
  ```
- Limit login interface access to specified ip addresses:
  ```
  JvMTECH:
    NeosHardening:
      allowedIPs:
        IPv4:
          - '172.20.30.40'
          - '172.20.0.0/24'
        IPv6:
          - '2001:0db8:85a3:0000:0000:8a2e:0370:7334'
          - '2001:db8:1234::/48'
  ```
  The client IP is read from `REMOTE_ADDR` by default. If your site runs behind a reverse proxy,
  configure the web server's real-IP handling (e.g. nginx `real_ip_header` / `set_real_ip_from`)
  so that `REMOTE_ADDR` contains the client IP. Only fall back to request headers if a trusted
  proxy **always overwrites** them – otherwise any client can bypass the allowlist by sending the
  header itself:
  ```
  JvMTECH:
    NeosHardening:
      allowedIPs:
        serverParamsIpKeys:
          10: 'HTTP_X_REAL_IP' # only if your proxy always overwrites X-Real-IP!
          20: 'REMOTE_ADDR'
  ```

  > **Upgrade note (security fix):** Earlier versions read the client IP from the
  > `X-Real-IP` / `X-Forwarded-For` request headers by default, which clients can set themselves,
  > and matched the login path on the raw, URL-encoded request URI (`/%6Eeos/...` skipped the
  > check). Both allowed bypassing the allowlist. The default is now `REMOTE_ADDR`; if editors
  > are locked out after updating, your web server does not pass the real client IP in
  > `REMOTE_ADDR` (see above).
- Require a logged-in backend user before any backend request reaches a controller:
  ```
  JvMTECH:
    NeosHardening:
      backendAuthentication:
        enabled: true
        # requiredRole: 'Neos.Neos:AbstractEditor' # default
        # publicPathsRegex: ''                     # default: login, login.<format>, login/token/<token>, logout
  ```
  Flow maps controller arguments – which can import and publish uploaded files or modify entities
  through property mapping – *before* it checks the policy of the action. This middleware rejects
  anonymous requests below `loginUri` in advance: `GET`/`HEAD` are redirected to the login form,
  all other methods get a `401` (the Neos UI then shows its re-login dialog). Only the login/logout
  routes stay public. Extend `publicPathsRegex` if your project has backend routes that must be
  reachable without a session (e.g. shared preview links).
- Define password strength requirements, defaults:
  ```
  JvMTECH:
    NeosHardening:
      checkPasswordStrengthOnAddUser: true
      checkPasswordStrengthOnSetUserPassword: true
      passwordRequirements:
        minLength: 8
        upperAndLowerCase: true
        numbers: true
        specialChars: false
        maxConsecutiveLetters: 0 # disabled
        maxConsecutiveNumbers: 0 # disabled
  ```
- An example for secure passwords (should be your standard because you use a password manager, right? 😉):
  ```
  JvMTECH:
    NeosHardening:
      passwordRequirements:
        minLength: 16
        upperAndLowerCase: true
        numbers: true
        specialChars: true
        maxConsecutiveLetters: 3
        maxConsecutiveNumbers: 3

  # "djxAHQC0bzc_tjd9nmg" would fail
  # "djx@HQC0bzc_tjd9nmg" would work
  ```
- Disable user on too many failed login attempts:
  ```
  JvMTECH:
    NeosHardening:
      checkFailedLogins: true
      blockAfterFailedLogins: 5
  ```
- Prevent reuse of old passwords:
  ```
  JvMTECH:
    NeosHardening:
      checkPasswordHistory: true
      passwordHistoryLength: 10
  ```
- - Force password reset on new account creation or admin update:
  ```
  JvMTECH:
    NeosHardening:
      forcePasswordResetAfterUpdate: true
  ```

## Backend module

Administrators get a "Hardening" module in the Neos backend (Administration > Hardening):

- List all users with their status, failed login count and whether a password change is required
- Activate deactivated users (also resets the failed login count)
- Deactivate users and end all of their sessions
- Require or drop a password change on next backend access
- Security checks: an overview of the options above, whether each is enabled and its current value

Access is granted to `Neos.Neos:Administrator` via the privilege target
`JvMTECH.NeosHardening:Backend.Module.Administration.Hardening`.

## *) Why hiding stuff?

Hiding the Neos version in the request headers and moving the login to an new url is nothing else than "[security by obsurity](https://en.wikipedia.org/wiki/Security_through_obscurity)".

Yes. But it's another layer to make it a little bit harder to get into your system. Therefore, it's a low-hanging fruit we should take.

---

by [jvmtech.ch](https://jvmtech.ch)
