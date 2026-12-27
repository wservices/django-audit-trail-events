# Security

## Checklist

- [ ] Every secret field of the tracked models is excluded.
- [ ] The application uses a role that can only read and insert.
- [ ] The web process doesn't know the login of the owner.
- [ ] `generate_checksums` and `verify_checksums` run from cron, and somebody
      gets the message when verifying fails.
- [ ] The newest checksum is stored on another machine from time to time.
- [ ] `EVENT_TRUST_PROXY_HEADERS` and `EVENT_TRUSTED_PROXY_COUNT` match your
      proxies.
- [ ] The addresses of the honeypot have a rate limit.
- [ ] Only the right people have the `view_*` permissions.

## What is protected, and what isn't

| Somebody can … | Edit or delete old events | Add false events |
|---|---|---|
| use your site | no | no |
| run code in the application, with the limited role | no | yes |
| use the owner's login | yes; the checksums reveal it unless they are replaced too | yes |

## Secrets in addresses

`request_path` keeps the query string, but replaces the value of a parameter
whose name suggests a secret: names that contain `token`, `secret`, `passw`,
`passphrase`, `credential`, `signature` or `session`, that end with `key`,
`otp`, `_code` or `jwt`, and `auth`, `authorization`, `code` and `pass`.

A secret in the path itself, such as `/reset/<token>/`, is **not** replaced.

## Personal data

Events contain names, login names and addresses, and they are meant to stay.
Decide how long you need them, and tell your users. The package has no command
to delete old events; the owner of the tables has to do that, and verifying
reports it afterwards.

## Report a vulnerability

Please don't open a public issue. Use "Report a vulnerability" on the
[Security page](https://github.com/wservices/django-audit-trail-events/security)
of the repository.
