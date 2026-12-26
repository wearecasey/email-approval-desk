#!/usr/bin/env python3
"""Sent Items duplicate check and trusted approval verification for email draft cards.

Zero external dependencies (Python 3.8+, standard library only).
This script never connects to a mailbox or sends mail. It validates a draft
card, requires a separate trusted human approval record (--approval), checks
that the approved outgoing content and card creation timestamp match the
approval's SHA-256 fingerprint, and checks a JSON snapshot of Sent Items to
block a repeat send when a matching send is already recorded.

Exit codes:
  0  CLEAR: valid separate human approval, fingerprint matches, not in Sent Items snapshot
  1  BAD INPUT: malformed JSON, missing/invalid fields, unsupported recipient format, or invalid CLI usage
  2  ALREADY SENT: matching send found in Sent Items snapshot (do not send)
  3  DO NOT SEND: missing/invalid approval, self-approval, predated approval, card_id mismatch, skipped, already sent, or edited after approval
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
BARE_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
NAMED_EMAIL_RE = re.compile(r'^[^<>@"]+\s*<([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})>$')
PREFIX_RE = re.compile(r"^(?:\s*(?:re|fwd|fw)\s*(?:\[\d+\])?\s*:\s*|\s*\[\d+\]\s*:\s*)+", re.IGNORECASE)
TAG_RE = re.compile(r"^(?:\s*\[[^\]]+\]\s*)+")

# Strict top-level key sets (draft-card.schema.json has "additionalProperties": false).
# A draft card and a separate approval record never share a key set, so a combined
# card+approval object cannot pass as either one.
CARD_KEYS = frozenset({
    "id", "status", "created_at", "drafted_by", "thread_id", "in_reply_to",
    "incoming", "outgoing", "approval", "send_result",
})
APPROVAL_KEYS = frozenset({
    "card_id", "decision", "decided_by", "decided_at", "approved_content_sha256",
})
# outgoing also forbids extra keys ("additionalProperties": false), so an unapproved
# field cannot ride along outside the fingerprint.
OUTGOING_KEYS = frozenset({"to", "cc", "bcc", "subject", "body"})
# incoming also forbids extra keys ("additionalProperties": false) and names its required fields.
INCOMING_KEYS = frozenset({"from", "to", "cc", "subject", "received_at", "body"})
INCOMING_REQUIRED = ("from", "to", "subject", "received_at", "body")


class CleanArgumentParser(argparse.ArgumentParser):
    """Use exit code 1 for CLI usage errors so exit code 2 stays reserved for duplicates."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(1)


# Strict ISO-8601 shape, checked on the text before parsing: YYYY-MM-DD, the letter T,
# HH:MM:SS with optional fractional seconds, then Z or an offset +HH:MM / -HH:MM.
# The offset ranges (hours 00-23, minutes 00-59) are checked separately below.
# Fractional seconds are limited to 1-6 digits, the precision Python compares exactly.
# The pattern is matched against the original text, so leading or trailing whitespace
# or a trailing newline is refused.
ISO8601_STRICT_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
    r"(?:Z|[+-]([0-9]{2}):([0-9]{2}))\Z"
)


def parse_iso8601(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value
    shape = ISO8601_STRICT_RE.match(text)
    if shape is None:
        return None
    if shape.group(1) is not None and (int(shape.group(1)) > 23 or int(shape.group(2)) > 59):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def has_control_chars(value: str) -> bool:
    """True if the text holds CR, LF, or any other ASCII control character (< 0x20 or 0x7F)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def parse_single_email(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    # Checked on the raw text, before strip(), so a line break cannot be trimmed away
    # or hidden inside a display name (header injection).
    if has_control_chars(raw):
        return None
    s = raw.strip()
    if not s:
        return None
    if BARE_EMAIL_RE.match(s):
        return s.lower()
    m = NAMED_EMAIL_RE.match(s)
    if m:
        return m.group(1).lower()
    return None


def validate_recipient_list(items: Any, field_name: str, required: bool) -> Tuple[Optional[List[str]], Optional[str]]:
    if items is None:
        if required:
            return None, f"{field_name} is required and must be a non-empty list of valid email addresses"
        return [], None
    if not isinstance(items, list):
        return None, f"{field_name} must be a list of valid email addresses"
    if required and not items:
        return None, f"{field_name} must be a non-empty list of valid email addresses"
    parsed: List[str] = []
    for idx, item in enumerate(items):
        addr = parse_single_email(item)
        if addr is None:
            return None, f"{field_name}[{idx}] is not a supported email address format"
        parsed.append(addr)
    return sorted(set(parsed)), None


def normalize_subject(subject: str) -> str:
    s = (subject or "").strip()
    while True:
        prev = s
        s = PREFIX_RE.sub("", s).strip()
        s = TAG_RE.sub("", s).strip()
        if s == prev:
            break
    s = re.sub(r"\s+", " ", s)
    return s.lower()


def canonical_outgoing(card: Dict[str, Any]) -> str:
    outgoing = card["outgoing"]
    to_addrs, _ = validate_recipient_list(outgoing.get("to"), "outgoing.to", required=True)
    cc_addrs, _ = validate_recipient_list(outgoing.get("cc"), "outgoing.cc", required=False)
    bcc_addrs, _ = validate_recipient_list(outgoing.get("bcc"), "outgoing.bcc", required=False)
    payload = {
        "bcc": bcc_addrs or [],
        "body": outgoing["body"],
        "cc": cc_addrs or [],
        "created_at": card["created_at"],
        "in_reply_to": card.get("in_reply_to") or "",
        "subject": outgoing["subject"],
        "thread_id": card.get("thread_id") or "",
        "to": to_addrs or [],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_fingerprint(card: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_outgoing(card).encode("utf-8")).hexdigest()


def validate_card(card: Any) -> Optional[str]:
    if not isinstance(card, dict):
        return "card must be a JSON object"
    extra = sorted(set(card) - CARD_KEYS)
    if extra:
        return (
            "card has fields that are not part of a draft card (" + ", ".join(extra) + "); "
            "a combined card+approval object is not a draft card"
        )
    for field in ("id", "status", "created_at", "drafted_by"):
        if not isinstance(card.get(field), str) or not card[field].strip():
            return f"card missing non-empty string field '{field}'"
    if card["status"] not in ("pending", "approved", "skipped", "sent", "blocked_duplicate"):
        return f"invalid card status '{card['status']}'"
    if parse_iso8601(card["created_at"]) is None:
        return "card 'created_at' must be a timezone-aware ISO-8601 timestamp"
    for opt_str in ("thread_id", "in_reply_to"):
        val = card.get(opt_str)
        if val is not None and not isinstance(val, str):
            return f"card '{opt_str}' must be a string or null"
    outgoing = card.get("outgoing")
    if not isinstance(outgoing, dict):
        return "card missing 'outgoing' object"
    extra_outgoing = sorted(set(outgoing) - OUTGOING_KEYS)
    if extra_outgoing:
        return (
            "card 'outgoing' has fields that are not part of an outgoing draft ("
            + ", ".join(extra_outgoing) + ")"
        )
    _, err = validate_recipient_list(outgoing.get("to"), "card outgoing.to", required=True)
    if err:
        return err
    for opt_list in ("cc", "bcc"):
        if opt_list in outgoing and outgoing[opt_list] is None:
            return f"card 'outgoing.{opt_list}' must be a list of valid email addresses when present, not null"
    _, err = validate_recipient_list(outgoing.get("cc"), "card outgoing.cc", required=False)
    if err:
        return err
    _, err = validate_recipient_list(outgoing.get("bcc"), "card outgoing.bcc", required=False)
    if err:
        return err
    if not isinstance(outgoing.get("subject"), str):
        return "card 'outgoing.subject' must be a string"
    if not isinstance(outgoing.get("body"), str) or not outgoing["body"].strip():
        return "card 'outgoing.body' must be a non-empty string"
    err = header_control_error(card)
    if err:
        return err
    err = validate_incoming(card)
    if err:
        return err
    has_thread = bool((card.get("thread_id") or "").strip())
    has_subj = bool(normalize_subject(outgoing["subject"]))
    if not has_thread and not has_subj:
        return "card must have a non-empty subject or thread_id so duplicate detection can run"
    return None


def validate_incoming(card: Dict[str, Any]) -> Optional[str]:
    """incoming may be missing or null. When it is an object, any to/cc/bcc key that is
    present must be a JSON list (never null), and header-like text must hold no control characters.
    It must also match draft-card.schema.json: only the keys from, to, cc, subject, received_at
    and body; from, to, subject, received_at and body present; from a non-empty string; subject
    and body strings; to a list with at least one item; each to and cc item a non-empty string;
    received_at a strict timezone-aware ISO-8601 timestamp."""
    incoming = card.get("incoming")
    if incoming is None:
        return None
    if not isinstance(incoming, dict):
        return "card 'incoming' must be an object or null"
    for key in ("to", "cc", "bcc"):
        if key in incoming:
            items = incoming[key]
            if not isinstance(items, list):
                return f"card 'incoming.{key}' must be a list when present, not null or another type"
            for idx, item in enumerate(items):
                if not isinstance(item, str):
                    return f"card 'incoming.{key}[{idx}]' must be a string"
                if has_control_chars(item):
                    return f"card 'incoming.{key}[{idx}]' contains a line break or control character"
    for key in ("from", "subject"):
        val = incoming.get(key)
        if isinstance(val, str) and has_control_chars(val):
            return f"card 'incoming.{key}' contains a line break or control character"
    # v8: match draft-card.schema.json for incoming.
    extra = sorted(set(incoming) - INCOMING_KEYS)
    if extra:
        return (
            "card 'incoming' has fields that are not part of an incoming message ("
            + ", ".join(extra) + ")"
        )
    for field in INCOMING_REQUIRED:
        if field not in incoming:
            return f"card 'incoming' missing required field '{field}'"
    if not isinstance(incoming["from"], str) or not incoming["from"]:
        return "card 'incoming.from' must be a non-empty string"
    for key in ("subject", "body"):
        if not isinstance(incoming[key], str):
            return f"card 'incoming.{key}' must be a string"
    if not isinstance(incoming["to"], list) or not incoming["to"]:
        return "card 'incoming.to' must be a list with at least one item"
    for key in ("to", "cc"):
        if key not in incoming:
            continue
        items = incoming[key]
        if not isinstance(items, list):
            return f"card 'incoming.{key}' must be a list when present, not null or another type"
        for idx, item in enumerate(items):
            if not isinstance(item, str) or not item:
                return f"card 'incoming.{key}[{idx}]' must be a non-empty string"
    if parse_iso8601(incoming["received_at"]) is None:
        return "card 'incoming.received_at' must be a timezone-aware ISO-8601 timestamp"
    return None


def header_control_error(card: Dict[str, Any]) -> Optional[str]:
    outgoing = card["outgoing"]
    if has_control_chars(outgoing["subject"]):
        return "card 'outgoing.subject' contains a line break or control character"
    for key in ("thread_id", "in_reply_to"):
        val = card.get(key)
        if isinstance(val, str) and has_control_chars(val):
            return f"card '{key}' contains a line break or control character"
    return None


def validate_sent_items(sent_items: Any) -> Optional[str]:
    if not isinstance(sent_items, list):
        return "sent items must be a JSON list"
    for idx, entry in enumerate(sent_items):
        if not isinstance(entry, dict):
            return f"sent items entry {idx} must be a JSON object"
        _, err = validate_recipient_list(entry.get("to"), f"sent_items[{idx}].to", required=True)
        if err:
            return err
        _, err = validate_recipient_list(entry.get("cc"), f"sent_items[{idx}].cc", required=False)
        if err:
            return err
        _, err = validate_recipient_list(entry.get("bcc"), f"sent_items[{idx}].bcc", required=False)
        if err:
            return err
        if not isinstance(entry.get("subject"), str):
            return f"sent_items[{idx}].subject must be a string"
        if has_control_chars(entry["subject"]):
            return f"sent_items[{idx}].subject contains a line break or control character"
        for opt_str in ("thread_id", "in_reply_to", "message_id"):
            val = entry.get(opt_str)
            if val is not None and not isinstance(val, str):
                return f"sent_items[{idx}].{opt_str} must be a string or null"
            if isinstance(val, str) and has_control_chars(val):
                return f"sent_items[{idx}].{opt_str} contains a line break or control character"
        if parse_iso8601(entry.get("sent_at")) is None:
            return f"sent_items[{idx}].sent_at must be a timezone-aware ISO-8601 timestamp"
    return None


def _all_recipients(obj: Dict[str, Any]) -> Set[str]:
    out: Set[str] = set()
    for k in ("to", "cc", "bcc"):
        addrs, _ = validate_recipient_list(obj.get(k), k, required=False)
        if addrs:
            out.update(addrs)
    return out


def find_duplicate(card: Dict[str, Any], sent_items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    draft_recipients = _all_recipients(card["outgoing"])
    draft_thread = (card.get("thread_id") or "").strip()
    draft_reply_to = (card.get("in_reply_to") or "").strip()
    draft_subject = normalize_subject(card["outgoing"].get("subject") or "")
    card_created = parse_iso8601(card["created_at"])

    for entry in sent_items:
        sent_recipients = _all_recipients(entry)
        if not (draft_recipients & sent_recipients):
            continue

        sent_thread = (entry.get("thread_id") or "").strip()
        sent_reply_to = (entry.get("in_reply_to") or "").strip()
        sent_subject = normalize_subject(entry.get("subject") or "")
        sent_at = parse_iso8601(entry.get("sent_at"))

        same_thread = bool(draft_thread and sent_thread and draft_thread == sent_thread)
        same_subject = bool(draft_subject and sent_subject and draft_subject == sent_subject)
        if not (same_thread or same_subject):
            continue

        same_incoming = bool(draft_reply_to and sent_reply_to and draft_reply_to == sent_reply_to)
        sent_after_draft = bool(sent_at is not None and card_created is not None and sent_at >= card_created)
        if same_incoming or sent_after_draft:
            return entry

    return None


def evaluate(card: Any, sent_items: Any, approval_record: Any) -> Tuple[int, str]:
    # Checked before field validation so the combined-object attack gets one clear refusal.
    if isinstance(card, dict) and isinstance(approval_record, dict):
        if approval_record is card or approval_record == card:
            return 3, "DO NOT SEND: the same object was supplied as both the draft card and the approval"
        card_has_approval_fields = bool(set(card) & (APPROVAL_KEYS - {"card_id"}))
        approval_has_card_fields = bool(set(approval_record) & (CARD_KEYS - {"approval"}))
        if card_has_approval_fields or approval_has_card_fields:
            return 3, "DO NOT SEND: a draft card and its approval must be separate objects; a combined card+approval object is refused"

    err = validate_card(card)
    if err:
        return 1, f"BAD INPUT: {err}"
    err = validate_sent_items(sent_items)
    if err:
        return 1, f"BAD INPUT: {err}"

    status = card["status"]
    if status == "sent":
        return 3, "DO NOT SEND: card is already marked sent"
    if status == "skipped":
        return 3, "DO NOT SEND: a human skipped this draft"
    if status == "blocked_duplicate":
        return 3, "DO NOT SEND: card is already marked blocked_duplicate"

    if not isinstance(approval_record, dict):
        return 3, "DO NOT SEND: separate trusted human approval record is required"

    if approval_record is card or approval_record == card:
        return 3, "DO NOT SEND: the same object was supplied as both the draft card and the approval"

    extra = sorted(set(approval_record) - APPROVAL_KEYS)
    if extra:
        return 3, (
            "DO NOT SEND: approval record has fields that are not part of an approval ("
            + ", ".join(extra) + "); a draft card or combined card+approval object is not an approval"
        )

    if approval_record.get("card_id") != card["id"]:
        return 3, "DO NOT SEND: approval card_id is missing or does not match card id"

    decision = approval_record.get("decision")
    if decision == "skip":
        return 3, "DO NOT SEND: a human skipped this draft"
    if decision != "send":
        return 3, "DO NOT SEND: no human approval recorded"

    decided_by = approval_record.get("decided_by")
    if not isinstance(decided_by, str) or not decided_by.strip():
        return 3, "DO NOT SEND: approval missing human approver (decided_by)"
    if decided_by.strip().lower() in (card["drafted_by"].strip().lower(), "drafter", "bot", "assistant"):
        return 3, "DO NOT SEND: drafter cannot self-approve a draft"

    decided_at = parse_iso8601(approval_record.get("decided_at"))
    card_created = parse_iso8601(card["created_at"])
    if decided_at is None:
        return 3, "DO NOT SEND: approval missing valid ISO-8601 decided_at timestamp"
    if card_created is not None and decided_at < card_created:
        return 3, "DO NOT SEND: approval timestamp predates draft card creation"

    recorded_fp = approval_record.get("approved_content_sha256")
    if not isinstance(recorded_fp, str) or not HEX64_RE.match(recorded_fp):
        return 3, "DO NOT SEND: approval missing valid SHA-256 fingerprint"

    live_fp = content_fingerprint(card)
    if live_fp != recorded_fp:
        return 3, "DO NOT SEND: draft changed after it was approved; needs a fresh human yes"

    dup = find_duplicate(card, sent_items)
    if dup is not None:
        when = dup.get("sent_at") or "unknown time"
        return 2, f"ALREADY SENT at {when}: do not send again"

    return 0, "CLEAR: approved, unchanged, and not found in Sent Items snapshot"


def _make_card(**overrides: Any) -> Dict[str, Any]:
    card: Dict[str, Any] = {
        "id": "test-card-1",
        "status": "pending",
        "created_at": "2026-12-21T14:00:00Z",
        "drafted_by": "drafter",
        "thread_id": "thread-1",
        "in_reply_to": "<msg-1@example.com>",
        "incoming": None,
        "outgoing": {
            "to": ["alex@example.com"],
            "subject": "Re: Reading night",
            "body": "Hi Alex, Thursday works on our end.",
        },
        "approval": None,
        "send_result": None,
    }
    card.update(overrides)
    return card


def _make_approval(card: Dict[str, Any], **overrides: Any) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "card_id": card["id"],
        "decision": "send",
        "decided_by": "owner",
        "decided_at": "2026-12-21T14:05:00Z",
        "approved_content_sha256": content_fingerprint(card),
    }
    rec.update(overrides)
    return rec


def run_selftest() -> int:
    tests: List[Tuple[str, int, Any, Any, Any]] = []

    c = _make_card()
    tests.append(("separate approval + empty sent items -> clear", 0, c, [], _make_approval(c)))

    c_emb = _make_card(status="approved")
    c_emb["approval"] = _make_approval(c_emb)
    tests.append(("embedded approval without separate --approval -> refused", 3, c_emb, [], None))

    tests.append((
        "same thread sent after draft created -> duplicate",
        2, c,
        [{"to": ["alex@example.com"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c),
    ))

    c_later = _make_card(created_at="2026-12-22T09:00:00Z", in_reply_to="<msg-2@example.com>")
    tests.append((
        "earlier message in same thread before draft created -> clear",
        0, c_later,
        [{"to": ["alex@example.com"], "subject": "Re: Reading night", "thread_id": "thread-1", "in_reply_to": "<msg-1@example.com>", "sent_at": "2026-12-21T16:30:00Z"}],
        _make_approval(c_later, decided_at="2026-12-22T09:05:00Z"),
    ))

    c_same_in = _make_card(created_at="2026-12-22T09:00:00Z", in_reply_to="<msg-1@example.com>")
    tests.append((
        "same in_reply_to already answered -> duplicate",
        2, c_same_in,
        [{"to": ["alex@example.com"], "subject": "Re: Reading night", "thread_id": "thread-1", "in_reply_to": "<msg-1@example.com>", "sent_at": "2026-12-21T16:30:00Z"}],
        _make_approval(c_same_in, decided_at="2026-12-22T09:05:00Z"),
    ))

    c_new_tid = _make_card(thread_id="thread-new")
    tests.append((
        "different thread id, same recipient + normalized subject sent after draft -> duplicate",
        2, c_new_tid,
        [{"to": ["alex@example.com"], "subject": "RE: [2]: Reading night", "thread_id": "thread-old", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c_new_tid),
    ))

    tests.append((
        "same subject, different recipient -> clear",
        0, c,
        [{"to": ["someone-else@example.com"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c),
    ))

    c_edited = _make_card()
    a_edited = _make_approval(c_edited)
    c_edited["outgoing"]["body"] = "Changed after approval."
    tests.append(("edited body after approval -> refused", 3, c_edited, [], a_edited))

    c_time_tamper = _make_card()
    a_time = _make_approval(c_time_tamper)
    c_time_tamper["created_at"] = "2026-12-21T14:04:00Z"
    tests.append(("changed created_at after approval -> refused", 3, c_time_tamper, [], a_time))

    tests.append(("approval missing card_id -> refused", 3, c, [], _make_approval(c, card_id=None)))
    tests.append(("approval predating card created_at -> refused", 3, c, [], _make_approval(c, decided_at="2026-12-21T13:59:00Z")))
    tests.append(("pending decision -> refused", 3, c, [], _make_approval(c, decision="pending")))
    tests.append(("skipped decision -> refused", 3, c, [], _make_approval(c, decision="skip")))
    tests.append(("already marked sent -> refused", 3, _make_card(status="sent"), [], _make_approval(c)))
    tests.append(("drafter self-approval -> refused", 3, c, [], _make_approval(c, decided_by="drafter")))

    # A combined card+approval object must never pass as both inputs.
    c_comb = _make_card()
    combined = dict(c_comb)
    combined.update(_make_approval(c_comb))
    tests.append(("combined card+approval object passed as both card and approval -> refused", 3, combined, [], combined))
    tests.append(("combined card+approval object passed as the approval beside a clean card -> refused", 3, c_comb, [], dict(combined)))
    c_comb_only = dict(combined)
    tests.append(("combined card+approval object passed as the card with a separate approval -> refused", 3, c_comb_only, [], _make_approval(c_comb)))
    a_extra = _make_approval(c)
    a_extra["outgoing"] = c["outgoing"]
    tests.append(("approval record carrying a draft-card field -> refused", 3, c, [], a_extra))
    tests.append(("draft card supplied as its own approval -> refused", 3, c, [], dict(c)))

    c_extra_out = _make_card()
    a_extra_out = _make_approval(c_extra_out)
    c_extra_out["outgoing"]["note"] = "An extra field outside the fingerprint."
    tests.append(("extra key inside outgoing -> bad input", 1, c_extra_out, [], a_extra_out))

    c_bad_bcc = _make_card()
    c_bad_bcc["outgoing"]["bcc"] = ['"book club"@example.org']
    tests.append(("unsupported quoted Bcc address -> bad input", 1, c_bad_bcc, [], _make_approval(c)))

    tests.append((
        "malformed sent items cc as string -> bad input",
        1, c,
        [{"to": ["other@example.com"], "cc": "alex@example.com", "subject": "Reading night", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c),
    ))

    tests.append((
        "approval with an invalid timezone offset (+00:99) -> refused",
        3, c, [], _make_approval(c, decided_at="2026-12-21T14:05:00+00:99"),
    ))
    tests.append((
        "approval with a wrong date/time separator (X) -> refused",
        3, c, [], _make_approval(c, decided_at="2026-12-21X14:05:00Z"),
    ))
    tests.append((
        "card created_at with a wrong date/time separator (X) -> bad input",
        1, _make_card(created_at="2026-12-21X14:00:00Z"), [], _make_approval(c),
    ))
    tests.append((
        "sent items sent_at with an invalid timezone offset (+00:99) -> bad input",
        1, c,
        [{"to": ["alex@example.com"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00+00:99"}],
        _make_approval(c),
    ))

    c_null_cc = _make_card()
    a_null_cc = _make_approval(c_null_cc)
    c_null_cc["outgoing"]["cc"] = None
    tests.append(("explicit null cc on the card -> bad input", 1, c_null_cc, [], a_null_cc))
    c_null_bcc = _make_card()
    a_null_bcc = _make_approval(c_null_bcc)
    c_null_bcc["outgoing"]["bcc"] = None
    tests.append(("explicit null bcc on the card -> bad input", 1, c_null_bcc, [], a_null_bcc))

    # v7: explicit null (or any non-list) in an incoming to/cc/bcc list is bad input.
    c_in_null = _make_card()
    c_in_null["incoming"] = {
        "from": "Jordan Lee <jordan@example.net>",
        "to": ["orders@example.org"],
        "cc": None,
        "subject": "Order 2041 delivery window",
        "received_at": "2026-12-21T11:15:00Z",
        "body": "Checking on order 2041.",
    }
    tests.append(("explicit null incoming.cc -> bad input", 1, c_in_null, [], _make_approval(c_in_null)))
    tests.append((
        "explicit null incoming.cc with a matching send in the snapshot -> bad input",
        1, c_in_null,
        [{"to": ["alex@example.com"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c_in_null),
    ))
    c_in_null_to = _make_card()
    c_in_null_to["incoming"] = dict(c_in_null["incoming"], cc=["fulfillment@example.net"], to=None)
    tests.append(("explicit null incoming.to -> bad input", 1, c_in_null_to, [], _make_approval(c_in_null_to)))

    # v7: timestamps are matched exactly as written; surrounding whitespace or a newline is refused.
    tests.append((
        "approval decided_at with a trailing newline -> refused",
        3, c, [], _make_approval(c, decided_at="2026-12-21T14:05:00Z\n"),
    ))
    tests.append((
        "card created_at with a trailing newline -> bad input",
        1, _make_card(created_at="2026-12-21T14:00:00Z\n"), [], _make_approval(c),
    ))
    tests.append((
        "card created_at with a leading space -> bad input",
        1, _make_card(created_at=" 2026-12-21T14:00:00Z"), [], _make_approval(c),
    ))
    tests.append((
        "sent items sent_at with a trailing newline -> bad input",
        1, c,
        [{"to": ["alex@example.com"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00Z\n"}],
        _make_approval(c),
    ))

    # v7: more than 6 fractional digits is refused, so sub-microsecond differences cannot compare equal.
    c_sub = _make_card(created_at="2026-12-21T14:09:00.0000009Z")
    tests.append((
        "approval decided_at earlier than created_at below one microsecond -> bad input",
        1, c_sub, [], _make_approval(c_sub, decided_at="2026-12-21T14:09:00.0000001Z"),
    ))
    tests.append((
        "approval decided_at with 7 fractional digits -> refused",
        3, c, [], _make_approval(c, decided_at="2026-12-21T14:05:00.0000001Z"),
    ))
    c_micro = _make_card(created_at="2026-12-21T14:00:00.123456Z")
    tests.append((
        "6 fractional digits still accepted -> clear",
        0, c_micro, [], _make_approval(c_micro, decided_at="2026-12-21T14:05:00.123456Z"),
    ))

    # v7: line breaks and control characters in recipients and other header fields are refused.
    c_crlf = _make_card()
    a_crlf = _make_approval(c_crlf)
    c_crlf["outgoing"]["to"] = ["Riley\r\nX-Note: changed <riley@example.com>"]
    tests.append(("recipient display name with CR LF and a header-like line -> bad input", 1, c_crlf, [], a_crlf))
    c_lf_end = _make_card()
    c_lf_end["outgoing"]["to"] = ["alex@example.com\n"]
    tests.append(("recipient with a trailing newline -> bad input", 1, c_lf_end, [], _make_approval(c)))
    c_tab = _make_card()
    c_tab["outgoing"]["cc"] = ["Riley\t<riley@example.com>"]
    tests.append(("cc recipient with a tab -> bad input", 1, c_tab, [], _make_approval(c)))
    c_subj_lf = _make_card()
    c_subj_lf["outgoing"]["subject"] = "Re: Reading night\r\nBcc: other@example.com"
    tests.append(("subject with CR LF and a header-like line -> bad input", 1, c_subj_lf, [], _make_approval(c)))
    tests.append((
        "sent items recipient with CR LF -> bad input",
        1, c,
        [{"to": ["Riley\r\nX-Note: changed <alex@example.com>"], "subject": "Reading night", "thread_id": "thread-1", "sent_at": "2026-12-21T14:10:00Z"}],
        _make_approval(c),
    ))

    # v8: when incoming is an object, it must match draft-card.schema.json.
    _DROP = object()

    def _with_incoming(**changes: Any) -> Dict[str, Any]:
        card = _make_card()
        incoming: Dict[str, Any] = {
            "from": "Jordan Lee <jordan@example.net>",
            "to": ["orders@example.org"],
            "cc": ["fulfillment@example.net"],
            "subject": "Order 2041 delivery window",
            "received_at": "2026-12-21T11:15:00Z",
            "body": "Checking on order 2041.",
        }
        for key, value in changes.items():
            if value is _DROP:
                incoming.pop(key, None)
            else:
                incoming[key] = value
        card["incoming"] = incoming
        return card

    c_in_nobody = _with_incoming(body=_DROP)
    tests.append(("v8.1 incoming missing required body -> bad input", 1, c_in_nobody, [], _make_approval(c_in_nobody)))
    c_in_from = _with_incoming(**{"from": ""})
    tests.append(("v8.2 incoming.from empty string -> bad input", 1, c_in_from, [], _make_approval(c_in_from)))
    c_in_to = _with_incoming(to=[])
    tests.append(("v8.3 incoming.to empty list -> bad input", 1, c_in_to, [], _make_approval(c_in_to)))
    c_in_recv = _with_incoming(received_at="2026-12-21T11:15:00Z\n")
    tests.append(("v8.4 incoming.received_at with a trailing newline -> bad input", 1, c_in_recv, [], _make_approval(c_in_recv)))
    c_in_bcc = _with_incoming(bcc=["archive@example.org"])
    tests.append(("v8.5 incoming.bcc, a key the schema does not define -> bad input", 1, c_in_bcc, [], _make_approval(c_in_bcc)))

    c_empty = _make_card(thread_id=None)
    c_empty["outgoing"]["subject"] = "   "
    tests.append(("empty subject + no thread_id -> bad input", 1, c_empty, [], _make_approval(c)))

    passed = 0
    total = 0
    for name, expected, card, sent, app in tests:
        code, msg = evaluate(card, sent, app)
        ok = code == expected
        total += 1
        if ok:
            passed += 1
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({msg})")

    # Command-line checks: the card path and the --approval path must be two distinct files.
    import contextlib
    import io
    import tempfile

    def cli_check(card_path: str, approval_path: str, sent_path: str) -> Tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = main(["check", card_path, "--approval", approval_path, "--sent", sent_path])
        return code, buf.getvalue().strip()

    with tempfile.TemporaryDirectory() as tmp:
        def dump(name: str, obj: Any) -> str:
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(obj, f)
            return path

        c_cli = _make_card()
        comb_cli = dict(c_cli)
        comb_cli.update(_make_approval(c_cli))
        p_comb = dump("combined.json", comb_cli)
        p_comb_copy = dump("combined-copy.json", comb_cli)
        p_card = dump("card.json", c_cli)
        p_appr = dump("approval.json", _make_approval(c_cli))
        p_sent = dump("sent.json", [])
        p_link = os.path.join(tmp, "approval-hardlink.json")
        try:
            os.link(p_card, p_link)
            hardlinks_supported = True
        except OSError:
            hardlinks_supported = False

        cli_tests = [
            ("CLI: clean card + separate approval file -> clear", 0, p_card, p_appr),
            ("CLI: combined object file passed as both card and --approval (same path) -> refused", 3, p_comb, p_comb),
            ("CLI: combined object copied to a second path, passed as both inputs -> refused", 3, p_comb, p_comb_copy),
        ]
        if hardlinks_supported:
            cli_tests.append(
                ("CLI: card file hard-linked as --approval (same file, different path) -> refused", 3, p_card, p_link)
            )
        for name, expected, cp, ap in cli_tests:
            code, msg = cli_check(cp, ap, p_sent)
            ok = code == expected
            total += 1
            if ok:
                passed += 1
            print(f"{'PASS' if ok else 'FAIL'}  {name}  ({msg})")
        if not hardlinks_supported:
            print("SKIP  CLI: card file hard-linked as --approval (same file, different path)  (this filesystem does not support hard links)")

    print(f"{passed}/{total} passed")
    return 0 if passed == total else 1


def load_json(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"BAD INPUT: could not read {path}: {exc}", file=sys.stderr)
        raise SystemExit(1)


def main(argv: Optional[List[str]] = None) -> int:
    parser = CleanArgumentParser(description="Sent Items duplicate check for approved email drafts.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="decide whether an approved draft may be sent")
    p_check.add_argument("card", help="path to draft card JSON")
    p_check.add_argument("--approval", required=True, help="path to separate trusted human approval JSON")
    p_check.add_argument("--sent", required=True, help="path to Sent Items snapshot JSON")

    p_fp = sub.add_parser("fingerprint", help="print the content fingerprint of a draft card")
    p_fp.add_argument("card", help="path to draft card JSON")

    sub.add_parser("selftest", help="run built-in tests")

    args = parser.parse_args(argv)
    if args.cmd == "selftest":
        return run_selftest()

    card = load_json(args.card)
    if args.cmd == "fingerprint":
        err = validate_card(card)
        if err:
            print(f"BAD INPUT: {err}", file=sys.stderr)
            return 1
        print(content_fingerprint(card))
        return 0

    try:
        same_file = os.path.samefile(args.card, args.approval)
    except OSError:
        same_file = os.path.realpath(args.card) == os.path.realpath(args.approval)
    if same_file:
        print("DO NOT SEND: the draft card and --approval point to the same file; the approval must come from a separate, human-controlled file")
        return 3

    approval_record = load_json(args.approval)
    sent_items = load_json(args.sent)
    code, msg = evaluate(card, sent_items, approval_record)
    print(msg)
    return code


if __name__ == "__main__":
    sys.exit(main())
