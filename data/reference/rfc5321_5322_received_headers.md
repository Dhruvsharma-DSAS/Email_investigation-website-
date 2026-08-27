# RFC 5321 and RFC 5322 — Received headers and trace information

Source: RFC 5321 (Simple Mail Transfer Protocol) and RFC 5322 (Internet
Message Format).

## RFC 5321 Section 4.4 — Trace Information

When an SMTP server accepts a message for relaying or for final
delivery, it inserts a trace record (also referred to interchangeably
as a "time stamp line" or "Received" line) at the top of the mail
data. This trace record indicates the identity of the host that sent
the message, the identity of the host that received the message (and
is inserting this time stamp), and the date and time the message was
received.

Relayed messages will have multiple time stamp lines. This allows
detection of loops in mail routing, as well as determination of the
time it takes for mail to move through the mail delivery system.

The syntax includes an optional "from" clause identifying the sending
host, a mandatory "by" clause identifying the receiving host, an
optional "via" clause, optional "with" clause identifying the
protocol used, an optional "id" clause, an optional "for" clause, and
a mandatory date-time.

Because each relay hop prepends its own Received line rather than
appending, the resulting header block is naturally in reverse
chronological order: the topmost Received header was added last (by
the server closest to final delivery), and the bottommost Received
header was added first (by the server closest to the originating
client). Reconstructing the true chronological path requires reading
the Received headers from bottom to top.

## Trace information integrity

RFC 5321 explicitly notes that the trace ("time stamp") information
is added by each relaying or delivering SMTP server, not by the
originating client, and each hop's own server is the one asserting
the identity and time for that hop. A forged or manually injected
Received line inserted before the actual first hop can attempt to
disguise the true origin, but the deterministic, non-forgeable
records are the ones actually inserted by the receiving organization's
own trusted infrastructure — the outermost (topmost) hops closer to
final delivery are the most reliable, since the recipient's own
servers wrote them.

## RFC 5322 Section 3.6.7 — Trace Fields

The "Return-Path" field is added by the final transport system that
delivers the message to its recipient. The Return-Path is intended to
contain the address and route back to the message's originator, and
is used to report undeliverable messages (bounces). A legitimate
message from a given domain should generally show a Return-Path
domain consistent with the From domain; a mismatch is not proof of
forgery on its own (mailing lists and some transactional mail systems
legitimately differ), but is a signal worth checking alongside other
indicators.

## Relevance to timestamp-order forgery detection

Because legitimate Received headers are inserted strictly in the
order each hop actually processed the message, a later-inserted
(higher, closer to the top) Received header timestamped earlier than
an earlier-inserted (lower) Received header is physically
inconsistent with how SMTP relaying works, and is a strong forgery
indicator — either a header was manually fabricated, or a relay's
clock was significantly wrong.
