# General phishing and business email compromise (BEC) awareness guidance

Note: this document is general awareness guidance compiled for this
project, not a specific numbered advisory from any agency. Do not cite
it as an official CERT-In advisory number — it isn't one. For an
authoritative, dated advisory, consult cert-in.org.in directly.

## Common red flags in business email compromise

BEC attacks typically impersonate a person of authority (a CEO, CFO,
or manager) to pressure an employee into an urgent, unusual financial
or informational action. Common patterns:

- **Urgency and secrecy combined.** A request framed as time-critical
  ("respond within the hour") and simultaneously asking the recipient
  not to discuss it with colleagues. Legitimate urgent requests rarely
  also require secrecy from the rest of the team.
- **Channel switch.** The message asks to move communication to a
  personal number, a different email address, or a messaging app,
  away from the organization's normal channels and their associated
  logging and mail security controls.
- **Payment or gift card requests via email alone.** A request to
  purchase gift cards, wire funds, or change banking details for a
  vendor, sent purely over email with no verification through a
  second channel (a phone call to a known number, not one provided in
  the email).
- **Lookalike domains.** A domain that differs from the real
  organization's domain by a single character, an added or removed
  hyphen, a doubled letter, or a different but similar-looking TLD.
  These are cheap to register and are the most common infrastructure
  used to make a spoofed sender address pass a casual glance.
- **Mixed-language social engineering.** Regional-language or
  code-mixed (for example, Hindi-English "Hinglish") phishing content
  is a known and growing pattern, particularly for messages
  impersonating a colleague or superior, since it can read as more
  personal and familiar than fully formal English phishing templates,
  and existing English-only detection tooling frequently misses it
  entirely.

## Newly registered domains

A domain registered very recently (days to a few weeks before use in
a phishing campaign) is a strong signal, because legitimate
organizations rarely stand up new production mail domains and put
them into business use within days of registration. Domain age alone
is not proof of malicious intent, but combined with other indicators
(authentication failures, lookalike naming, urgent financial requests)
it substantially raises suspicion.

## Infrastructure attribution caution

Geolocating the technical origin of an email (the IP address of the
sending server) identifies where the sending infrastructure is
hosted, not who is operating it. Attackers routinely use commercial
cloud hosting, compromised third-party servers, or anonymization
services (including Tor exit nodes) specifically because it separates
their real location and identity from the infrastructure a defender
can observe. Any report presenting geolocation results should
distinguish clearly between infrastructure location and actor
identity, and should reduce confidence sharply — not simply note it
as a caveat — when the origin is a known datacenter, hosting
provider, or anonymization network.
