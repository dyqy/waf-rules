# ShopHop WAF rules

Custom Cloudflare WAF rules I wrote and run in production for [shophop.au](https://shophop.au), a grocery price-comparison site I built and operate solo. Pulled from the live rule set and sanitized (no real IPs, no internal paths beyond what's needed to explain the rule).

## Why these exist

Running a small site solo means you're your own SOC. These came out of watching real traffic in the Cloudflare analytics and WAF event logs, not a generic template.

## 1. Block common probe paths

Attackers (and scanners) routinely probe for WordPress admin paths, leaked `.env` files, `phpinfo()` dumps, exposed `.git` directories and the XML-RPC endpoint, none of which exist on this stack. Blocking the path pattern outright removes noise from the logs and closes off a class of recon attempts for free, since the site was never built on WordPress in the first place.

```
(starts_with(lower(http.request.uri.path), "/wp-")
  or lower(http.request.uri.path) contains "/wp-admin"
  or lower(http.request.uri.path) contains "/wp-login"
  or lower(http.request.uri.path) contains "/wp-content"
  or lower(http.request.uri.path) contains "/wp-includes"
  or lower(http.request.uri.path) contains "/.env"
  or lower(http.request.uri.path) contains "phpinfo"
  or starts_with(http.request.uri.path, "/.git")
  or lower(http.request.uri.path) contains "/xmlrpc.php")
-> Block
```

## 2. Block bulk scrapers and no-value crawlers

A grocery price-comparison site is an obvious scraping target. This rule blocks known scraper/bot user agents (data-harvesting crawlers, SEO scrapers, academic dataset bots) by matching on known `User-Agent` substrings, while explicitly allowing legitimate search engine and AI crawlers through (they're worth the traffic for SEO and discoverability; the no-value ones aren't).

```
(lower(http.user_agent) contains "bytespider"
  or lower(http.user_agent) contains "arquivo"
  or lower(http.user_agent) contains "diffbot"
  or lower(http.user_agent) contains "omgili"
  or lower(http.user_agent) contains "imagesiftbot"
  or lower(http.user_agent) contains "img2dataset"
  or lower(http.user_agent) contains "webzio"
  or lower(http.user_agent) contains "sentibot"
  or lower(http.user_agent) contains "semrushbot-ocob"
  ... /* full list is longer; same pattern throughout */)
-> Block
```

## 3. Block empty User-Agent + known-bad networks

This is the rule I actually wrote in response to a live incident: a burst of requests with no `User-Agent` header at all, hitting the site hard enough to show up in the request-rate dashboard. A blank `User-Agent` is almost never a real browser, so I block it outright, carved out for the handful of legitimate uses that also send no UA (my own health checks, a documented API path, `robots.txt`). I also pull in Spamhaus's DROP list (known hijacked/malicious network ranges) as a Cloudflare IP list and block on that independently of the User-Agent check, so a spoofed UA from a listed network still gets stopped.

```
(http.user_agent eq ""
  and not (
    ip.src in {<allowed-service-ips>}
    or starts_with(http.request.uri.path, "/api/mcp")
    or starts_with(http.request.uri.path, "/.well-known/")
    or http.request.uri.path eq "/robots.txt"
    or http.request.uri.path eq "/api/health"
  )
) or (ip.src in $shophop_bad_nets)
-> Block
```

`$shophop_bad_nets` is a Cloudflare IP list sourced from Spamhaus's DROP list, refreshed independently of this rule.

## Notes

These rules are live and actively enforcing (`Block`) in production, not drafts. Rule 3 carves out explicit exceptions for my own services and crawlers I want to keep, rather than blocking first and fixing complaints later, since a false positive on a legitimate user is worse than letting a bit more scraper traffic through.
