import csv
import hashlib
import os
import random
import re
import sys


def normalise_text(text):
    lowered = text.lower()
    lowered = re.sub(r"https?://\S+", " URLTOKEN ", lowered)
    lowered = re.sub(r"\S+@\S+\.\S+", " EMAILTOKEN ", lowered)
    lowered = re.sub(r"<[^>]+>", " ", lowered)
    lowered = re.sub(r"\d+", " NUMTOKEN ", lowered)
    lowered = re.sub(r"[^\w\s]", " ", lowered)
    lowered = re.sub(r"\s+", " ", lowered)
    return lowered.strip()


def exact_key(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def shingles(text, size=5):
    words = text.split()
    result = set()
    index = 0
    while index + size <= len(words):
        piece = " ".join(words[index:index + size])
        result.add(piece)
        index = index + 1
    if len(result) == 0 and len(words) > 0:
        result.add(" ".join(words))
    return result


def jaccard(set_a, set_b):
    if len(set_a) == 0 or len(set_b) == 0:
        return 0.0
    overlap = len(set_a & set_b)
    union = len(set_a | set_b)
    return overlap / union


def campaign_fingerprint(subject, body):
    combined = normalise_text(subject) + " " + normalise_text(body)[:100]
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]


def load_rows(path):
    rows = []
    handle = open(path, "r", encoding="utf-8", errors="ignore")
    reader = csv.DictReader(handle)
    for row in reader:
        subject = row.get("subject", "")
        body = row.get("body", "")
        if body == "":
            body = row.get("text", "")
        label = row.get("label", "")
        source = row.get("source", os.path.basename(path))

        if body.strip() == "":
            continue
        if label.strip() == "":
            continue

        rows.append({
            "subject": subject,
            "body": body,
            "label": label.strip(),
            "source": source,
        })
    handle.close()
    return rows


def remove_exact_duplicates(rows):
    seen = set()
    kept = []
    removed = 0
    for row in rows:
        key = exact_key(normalise_text(row["body"]))
        if key in seen:
            removed = removed + 1
            continue
        seen.add(key)
        kept.append(row)
    return kept, removed


def remove_near_duplicates(rows, threshold=0.80):
    buckets = {}
    kept = []
    removed = 0

    for row in rows:
        normalised = normalise_text(row["body"])
        row_shingles = shingles(normalised)

        bucket_key = row["label"] + "_" + str(len(normalised) // 500)
        if bucket_key not in buckets:
            buckets[bucket_key] = []

        is_duplicate = False
        for existing in buckets[bucket_key]:
            score = jaccard(row_shingles, existing["shingles"])
            if score >= threshold:
                is_duplicate = True
                if len(row["body"]) > len(existing["row"]["body"]):
                    existing["row"] = row
                    existing["shingles"] = row_shingles
                break

        if is_duplicate:
            removed = removed + 1
        else:
            buckets[bucket_key].append({"row": row, "shingles": row_shingles})

    for bucket_key in buckets:
        for entry in buckets[bucket_key]:
            kept.append(entry["row"])

    return kept, removed


def split_by_campaign(rows, test_fraction=0.2, seed=42):
    groups = {}
    for row in rows:
        fingerprint = campaign_fingerprint(row["subject"], row["body"])
        if fingerprint not in groups:
            groups[fingerprint] = []
        groups[fingerprint].append(row)

    fingerprints = sorted(groups.keys())
    random.Random(seed).shuffle(fingerprints)

    cutoff = int(len(fingerprints) * (1.0 - test_fraction))
    train_keys = fingerprints[:cutoff]
    test_keys = fingerprints[cutoff:]

    train = []
    test = []
    for key in train_keys:
        for row in groups[key]:
            train.append(row)
    for key in test_keys:
        for row in groups[key]:
            test.append(row)

    return train, test, len(groups)


def label_counts(rows):
    counts = {}
    for row in rows:
        label = row["label"]
        if label not in counts:
            counts[label] = 0
        counts[label] = counts[label] + 1
    return counts


def source_counts(rows):
    counts = {}
    for row in rows:
        source = row["source"]
        if source not in counts:
            counts[source] = 0
        counts[source] = counts[source] + 1
    return counts


def write_csv(path, rows):
    handle = open(path, "w", encoding="utf-8", newline="")
    writer = csv.DictWriter(handle, fieldnames=["text", "label", "source"])
    writer.writeheader()
    for row in rows:
        writer.writerow({
            "text": row["body"],
            "label": row["label"],
            "source": row["source"],
        })
    handle.close()


def build(input_paths, output_dir):
    all_rows = []
    for path in input_paths:
        rows = load_rows(path)
        print("Loaded", len(rows), "rows from", path)
        all_rows = all_rows + rows

    print()
    print("Total loaded:", len(all_rows))

    all_rows, exact_removed = remove_exact_duplicates(all_rows)
    print("Exact duplicates removed:", exact_removed)

    all_rows, near_removed = remove_near_duplicates(all_rows)
    print("Near duplicates removed:", near_removed)
    print("Remaining:", len(all_rows))

    train, test, group_count = split_by_campaign(all_rows)

    print()
    print("Distinct campaigns:", group_count)
    print("Train rows:", len(train), label_counts(train))
    print("Test rows :", len(test), label_counts(test))

    print()
    print("Source mix in train:", source_counts(train))
    print("Source mix in test :", source_counts(test))

    train_labels = label_counts(train)
    test_labels = label_counts(test)
    for label in train_labels:
        if label not in test_labels:
            print()
            print("WARNING: label", label, "is missing from the test set")

    for label in train_labels:
        total = len(train)
        share = train_labels[label] / total
        if share > 0.7 or share < 0.3:
            print()
            print("WARNING: class imbalance —", label, "is",
                  round(share * 100, 1), "percent of train")

    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)

    write_csv(os.path.join(output_dir, "train.csv"), train)
    write_csv(os.path.join(output_dir, "test.csv"), test)

    print()
    print("Written to", output_dir)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python build_dataset.py <input1.csv> [input2.csv ...]")
        print()
        print("Each input CSV needs columns: subject, body (or text), label")
        print("An optional 'source' column is used for the source mix report.")
    else:
        build(sys.argv[1:], "data")
