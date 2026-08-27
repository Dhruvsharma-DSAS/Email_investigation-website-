# Datasets — detailed guide

Read this before downloading anything. The order of operations matters
more than which corpus you pick.

## SECURITY WARNING — read first

Phishing corpora contain live malware, working credential-harvest links,
and real attack payloads. They are not sanitised.

Rules:
- Never open a corpus file in a browser or email client.
- Never double-click an extracted attachment.
- Read the files programmatically only, in Python.
- Extract into a folder your antivirus does not auto-scan, or your AV
  will quarantine and corrupt the corpus mid-download.
- Never click a URL you find inside one, even to "check if it's dead".

The Nazario corpus documentation carries this warning explicitly. Treat
every corpus the same way.

## The corpora

### Phishing Pot — start here
https://github.com/rf-peixoto/phishing_pot

Around 4,300 real phishing emails collected by a honeypot. The reason to
prefer this one: it ships **full headers, timestamps, and complete
message content**, as .eml files. Every other phishing corpus is
body-only or has been stripped.

That matters specifically because header_analyzer.py needs emails with
intact Received chains to test against. This is the only corpus that
gives both classifier training data and forensics test data.

Get this first.

### Nazario phishing corpus
https://monkey.org/~jose/phishing/

The academic standard, roughly 4,500 phishing emails collected over
nearly two decades from one person's inbox. Widely cited, useful for a
methodology section.

Caveat: it is old. Emails from 2005 do not look like emails from 2026.
Use it, but do not use it alone.

### SpamAssassin public corpus
https://spamassassin.apache.org/old/publiccorpus/

The main source of legitimate mail. It contains:
- easy_ham: 2500 obviously-legitimate messages
- hard_ham: 250 legitimate messages that LOOK spammy (HTML, coloured
  text, marketing language)
- spam: 500 spam messages

Use hard_ham deliberately. It is the set that stops the model from
learning "HTML equals phishing", which is a real and common failure.

### Enron email dataset
https://www.cs.cmu.edu/~enron/

Half a million real business emails. Huge, and the only large public set
of genuine corporate mail.

Use it sparingly. Heavy reliance on Enron for the benign class
introduces bias — it is 2000s American corporate email and nothing
else. If Enron is the only ham source, the model partly learns "is this
Enron?" instead of "is this safe?". Take a few thousand messages, not
the whole thing.

### Pre-merged options
- MeAJOR corpus (Zenodo) — around 108,000 samples, already normalised
  and anonymised, with source labels retained
- Kaggle has several combined phishing CSVs

These save time. But keep the source column — it's needed to check that
both classes draw from multiple corpora.

## The build pipeline

`build_dataset.py` does four things, in this order:

**1. Strip artifacts.** URLs, email addresses, HTML tags and numbers are
replaced with tokens. Without this the model learns corpus-specific
formatting instead of language.

**2. Remove exact duplicates.** Hash of the normalised body.

**3. Remove near duplicates.** Shingle overlap at Jaccard 0.80, keeping
the longest version of each cluster. Phishing corpora are full of
near-identical variants.

**4. Split by campaign, not by message.** Each email is fingerprinted by
its subject plus the first 100 characters of body. All variants of one
campaign go to the same side of the split.

That last step is the one everyone skips and it is the most important.
A random message-level split puts variants of the same phishing template
in both train and test, so the test set is effectively the training set
and the accuracy number is fiction.

The script prints the source mix for train and test. Check it. If one
class comes from a single corpus, add another source before training
anything.

Usage:
```
python build_dataset.py phishing_pot.csv spamassassin.csv enron_sample.csv
```

Each input needs columns: subject, body (or text), label, and optionally
source.

Output: data/train.csv and data/test.csv with columns text, label,
source.

Implementation note: `normalise_text` strips punctuation as well as
URLs/emails/tags/digits before shingling. Without that, minor
punctuation differences between otherwise-identical variants (a comma,
a period) shift every subsequent 5-word shingle and the near-duplicate
detector under-catches — verified this by hand: two paraphrased
variants scored 0.08 Jaccard before the fix and correctly separated
template variants (same text, swapped domain) scored 1.0 after it.

## Building the Hindi and Hinglish set

No public dataset exists for this. That is precisely why it is a
differentiator — and why the process must be documented, because a
judge will ask where the data came from.

### Target
200 to 300 examples is enough to demonstrate the capability. This is not
a production model; it is proof that English-only models miss an entire
attack category.

Aim for roughly half phishing, half legitimate. Legitimate Hinglish is
needed too, or the model just learns "Hinglish equals phishing".

### Sources
- Spam folders across the team
- Family and friends who consent, with their own accounts
- SMS phishing translated into email format (a smishing message and a
  phishing email use nearly identical language)

### Privacy protocol — do this, and write it down

Before any message goes into the dataset:
1. Remove the recipient's name and email address.
2. Remove any phone number, account number, or amount tied to a real
   person.
3. Never include a legitimate email from someone who did not agree to
   it. The phishing side is easy — nobody's privacy is harmed by
   preserving a scam. The legitimate side needs explicit consent.
4. Never include anything from a college or work account without asking
   whoever administers it.

Write this protocol into the project README. "We anonymised recipients
and obtained consent for legitimate samples" is a strong answer. "We
just copied from our inboxes" is not.

### Labelling protocol

Two people label every message independently. Where they disagree, a
third person decides.

Then compute Cohen's kappa on the two annotators' labels. Published
work on this reports figures around 0.91, a reasonable target. If kappa
is below about 0.7, the labelling guidelines are unclear — rewrite them
and relabel, do not just proceed.

### Format
Same three columns. Add a language column with values en, hi, or
hinglish to report per-language accuracy separately.

## What to report, and what not to claim

Report:
- Accuracy, precision, recall and F1 on the campaign-split test set
- The source mix of both classes
- Per-language accuracy if the Hinglish set was built
- Number of distinct campaigns, not just number of messages

Do not claim:
- A single accuracy figure with no context
- Anything above about 97 percent without explaining why it is real
- That the model generalises to email that has not been tested

If a number looks too good, it almost certainly is. Investigate before
presenting it. A realistic honest figure for a clean campaign split with
mixed sources is somewhere in the low-to-mid nineties.

## Deliberately not using

- **Shodan** — the useful tier is paid, and it adds little over ASN
  classification for this use case. Mention it on the architecture
  slide as a future integration instead.
- **Any commercial email security API** — this project builds the tool,
  it does not resell one.
- **Live URL fetching** to check if a phishing link is active — never
  do this, no exceptions, especially on demo day. See rule 4 in
  CLAUDE.md.
