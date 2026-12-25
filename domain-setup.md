# afterburner.eu.org - cutover checklist

Status when this was written: eu.org request `20261222162326-arf-29277` is still
pending approval at nic.eu.org, and `afterburner.eu.org` does not resolve yet.
The Cloudflare zone `afterburner.eu.org` already exists with the nameservers
`leif.ns.cloudflare.com` and `wanda.ns.cloudflare.com`.

Verified fact: `afterburnerz.github.io` resolves to
185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153.

## 1. Wait for eu.org approval

The request is approved manually (usually by email). Approval comes by email
and the request is tied to the account owner's email, so an agent can't
resubmit or check it - only the owner can. The eu.org request already lists
the two Cloudflare nameservers, so delegation switches automatically once it
is approved, and the Cloudflare zone becomes active automatically.

Until then the site stays on https://afterburnerz.github.io - no action needed.

Check delegation from any terminal:

```
nslookup -type=ns afterburner.eu.org 1.1.1.1
```

You should see `leif.ns.cloudflare.com` and `wanda.ns.cloudflare.com`.

## 2. Add DNS records in Cloudflare

Cloudflare dashboard -> zone `afterburner.eu.org` -> DNS -> Records.

Recommended (simple, works because afterburner.eu.org is a subdomain of eu.org):

| Type  | Name | Content                     | Proxy    |
| ----- | ---- | --------------------------- | -------- |
| CNAME | @    | afterburnerz.github.io      | DNS only |
| CNAME | www  | afterburnerz.github.io      | DNS only |

Alternative (apex-style, equivalent for GitHub Pages):

- A `@` -> 185.199.108.153
- A `@` -> 185.199.109.153
- A `@` -> 185.199.110.153
- A `@` -> 185.199.111.153
- CNAME `www` -> afterburnerz.github.io

Keep the proxy (orange cloud) OFF at first. If proxying later, set SSL mode to
Full (strict) to avoid redirect loops.

## 3. Point GitHub Pages at the domain

Repo `afterburnerz/afterburnerz.github.io` -> Settings -> Pages ->
Custom domain: `afterburner.eu.org` -> Save. Wait for the DNS check to pass,
then enable "Enforce HTTPS". GitHub adds a `CNAME` file to the repo, and
afterburnerz.github.io will start redirecting to the custom domain.

## 4. Add the domain to reCAPTCHA

reCAPTCHA admin console -> the v2 Invisible key used by chat.html ->
Settings -> Domains -> add `afterburner.eu.org` (and keep the existing
hosts). The site key is public; the secret stays in `worker/.dev.vars` and as
a Worker secret. Without this step signup breaks on the new domain.

## 5. Verify

```
nslookup afterburner.eu.org 1.1.1.1
curl -I https://afterburner.eu.org
```

The page should return 200 over HTTPS and look identical to the GitHub Pages
version. Then open the chat on the new domain and test that signup (reCAPTCHA)
and the chat still work.

## Reminder

Keep the site anonymous: no real name, location, email or phone anywhere.
