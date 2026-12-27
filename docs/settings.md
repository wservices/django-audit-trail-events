# Settings

| Setting | Default | Meaning |
|---|---|---|
| `EVENT_DB_ALIAS` | `"event"` | The database of the events. `"default"` for your main one. |
| `EVENT_DB_NAME` | `""` | A label stored with each event, to tell several systems apart. |
| `EVENT_TRACKED_MODELS` | `[]` | The models to track. See {doc}`tracking`. |
| `EVENT_TRUST_PROXY_HEADERS` | `False` | Take the address from the headers of a proxy. |
| `EVENT_TRUSTED_PROXY_COUNT` | `1` | How many proxies add an address to `X-Forwarded-For`. |
| `EVENT_TRUST_REQUEST_ID` | `False` | Take the request id from `X-Request-ID`. |
| `EVENT_SEAL_DELAY` | `60` | Seconds an event waits before it is sealed. |
| `EVENT_HONEYPOT_DELAY` | `0.0` | Seconds the honeypot waits, at most 2. |

## Behind a proxy

Without `EVENT_TRUST_PROXY_HEADERS`, events have the address that connected to
Django. Behind a proxy, that is the proxy.

Turn it on only if every request comes through a proxy that sets the header, as
nginx does with:

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

A client can send an `X-Forwarded-For` of its own, and the proxy adds the real
address at the end. That is why the address is counted from the right:

```text
X-Forwarded-For: 198.51.100.7, 203.0.113.9
                 made up       real, added by the proxy
```

With two proxies in a row, such as a CDN and nginx, set
`EVENT_TRUSTED_PROXY_COUNT = 2`. Don't count a proxy that is reached through a
Unix socket. If the number is too low you record a proxy; if it is too high,
the client can choose the address.

## Request id

Every request gets a new id, returned in the header `X-Request-ID`. Set
`EVENT_TRUST_REQUEST_ID` only if a proxy in front **replaces** that header.
Otherwise the client chooses the id in your trail.
