# MITRE ATT&CK — T1566 Phishing

Source: MITRE ATT&CK Enterprise Matrix, Initial Access tactic (TA0001).

## T1566 Phishing (parent technique)

Adversaries send phishing messages to gain access to victim systems.
All forms of phishing are electronically delivered social engineering.
Phishing can be targeted, known as spearphishing. In spearphishing,
a specific individual, company, or industry is targeted by the
adversary. More generally, adversaries can conduct non-targeted
phishing, such as in mass credential harvesting campaigns.

## T1566.001 Spearphishing Attachment

Adversaries send spearphishing emails with a malicious attachment
in an attempt to gain access to victim systems. Spearphishing
attachment is a specific variant of spearphishing. It is different
from other forms of spearphishing in that it employs the use of
malware attached to an email. All forms of spearphishing are
electronically delivered social engineering targeted at a specific
individual, company, or industry. In this scenario, adversaries
attach a file to the spearphishing email and usually rely on User
Execution to gain execution and access.

Detection relevance: static inspection of attachments (declared MIME
type vs. actual file signature, double extensions, macro presence,
active-content markers in PDFs) is a standard first-line control
against this technique, without needing to execute or render the
payload.

## T1566.002 Spearphishing Link

Adversaries send spearphishing emails with a malicious link in an
attempt to gain access to victim systems. Spearphishing with a link
is a specific variant of spearphishing. It is different from other
forms of spearphishing in that it employs the use of links to
download malware, or to direct a victim to a credential-harvesting
page, rather than attaching a malicious file.

Detection relevance: lexical URL analysis (IP-literal hosts, excessive
subdomains, suspicious TLDs, URL shorteners, punycode) can flag likely
malicious links without ever visiting them.

## T1566.003 Spearphishing via Service

Adversaries send spearphishing messages via third-party services
(social media, personal webmail, messaging platforms) rather than
directly through organizationally controlled channels. This can
increase the chance of success because the destination email is not
scrutinized by the same mail security tooling that inspects the
organization's normal channel.

## Relevance to header forensics

Spearphishing (all sub-techniques) commonly co-occurs with sender
address spoofing or lookalike domain registration — the display name
claims a trusted brand while the Return-Path, Reply-To, or Message-ID
domain resolves to attacker-registered infrastructure. Checking
domain alignment between From, Return-Path, Reply-To, and Message-ID
is a deterministic, low-cost control that directly detects this
pattern regardless of which T1566 sub-technique was used.
