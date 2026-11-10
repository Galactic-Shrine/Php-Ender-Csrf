# Ender CSRF

`CsrfTokenManager` issues cryptographically random 256-bit one-time tokens per purpose, stores their SHA-256 digest in a server-side session, enforces an expiry and validates in constant time. Generate tokens on the GET form page and consume them on POST.

Use for cookie-authenticated browser actions; state-changing API calls with Bearer credentials are outside this middleware's scope. A page with multiple forms of the same purpose needs a more advanced multiple-token scheme. Do not cache HTML containing personalized tokens publicly.
