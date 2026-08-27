import io
import mailbox
import os
import tempfile

import extract_msg
from pypdf import PdfReader

MAX_MBOX_MESSAGES = 50

HEADER_LINE_INDICATORS = ["received:", "return-path:", "delivered-to:", "from:", "subject:"]


def detect_format(file_bytes, filename):
    if file_bytes.startswith(b"%PDF-"):
        return "pdf"

    if file_bytes.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "msg"

    if file_bytes.startswith(b"From "):
        return "mbox"

    lowered_filename = filename.lower() if filename else ""

    if lowered_filename.endswith(".msg"):
        return "msg"
    if lowered_filename.endswith(".mbox"):
        return "mbox"
    if lowered_filename.endswith(".pdf"):
        return "pdf"
    if lowered_filename.endswith(".eml") or lowered_filename.endswith(".txt"):
        return "eml"

    try:
        text_start = file_bytes[:1000].decode("utf-8", errors="ignore").lower()
    except Exception:
        text_start = ""

    for indicator in HEADER_LINE_INDICATORS:
        if indicator in text_start:
            return "eml"

    return "unknown"


def extract_from_msg(file_bytes):
    temp_file = tempfile.NamedTemporaryFile(suffix=".msg", delete=False)
    temp_path = temp_file.name
    temp_file.write(file_bytes)
    temp_file.close()

    try:
        message = extract_msg.Message(temp_path)
        header_text = message.header
        body_text = message.body if message.body is not None else ""

        if header_text is not None and str(header_text).strip() != "":
            combined_text = str(header_text).rstrip() + "\n\n" + body_text
        else:
            combined_text = (
                "Subject: " + str(message.subject or "") + "\n"
                + "From: " + str(message.sender or "") + "\n"
                + "Date: " + str(message.date or "") + "\n\n"
                + body_text
            )

        message.close()
    finally:
        os.unlink(temp_path)

    return combined_text.encode("utf-8", errors="ignore")


def extract_from_mbox(file_bytes):
    temp_file = tempfile.NamedTemporaryFile(suffix=".mbox", delete=False)
    temp_path = temp_file.name
    temp_file.write(file_bytes)
    temp_file.close()

    raw_messages = []
    try:
        mbox = mailbox.mbox(temp_path)
        count = 0
        for message in mbox:
            if count >= MAX_MBOX_MESSAGES:
                break
            raw_messages.append(message.as_bytes())
            count = count + 1
        mbox.close()
    finally:
        os.unlink(temp_path)

    return raw_messages


def extract_text_from_pdf(file_bytes):
    reader = PdfReader(io.BytesIO(file_bytes))

    text_parts = []
    for page in reader.pages:
        page_text = page.extract_text()
        if page_text:
            text_parts.append(page_text)

    return "\n".join(text_parts)
