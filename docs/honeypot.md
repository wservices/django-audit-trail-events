# Honeypot

Scanners try addresses such as `/wp-login.php` on every site. Send those your
project doesn't use to the honeypot:

```python
from django.urls import re_path
from django_events.honeypot import honeypot_view

urlpatterns = [
    # ...
    re_path(r"^(?:wp-login\.php|xmlrpc\.php)$", honeypot_view),
    re_path(r"^(?:wp-admin|phpmyadmin)(?:/.*)?$", honeypot_view),
]
```

Each request is answered with "Invalid credentials." and status 401, and is
recorded as an `AuthEvent` with the action `SIGN_IN_TRAP`. The event contains
the address and the login name that was tried, and whether that user exists.
Passwords are never recorded.

```{important}
Each request adds a row that can't be deleted. Limit the number of requests per
address, in your web server or in a middleware.
```

`EVENT_HONEYPOT_DELAY` delays the answer by up to 2 seconds. It keeps a worker
busy for that time, so leave it at 0 unless you have workers to spare.
