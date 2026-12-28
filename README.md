# Email Approval Desk

A small, free starter pattern for letting an AI assistant draft emails **without holding send permission**.

This pattern came out of running CASEY, a commercial production company, on multiple Grok Bot desks: several desks draft email, but only one holds permission to send it, and a person approves every outgoing message in full.

![Approval board sample preview with synthetic Example Books data](docs/approval-board-sample.png)

A person reads the full incoming message and the full outgoing draft, then approves or skips it. One separate Authorized Sender sends only drafts backed by a valid human approval record, after checking a Sent Items snapshot to block a repeat send when an earlier send is already recorded.

This is a free starter published by CASEY Creative Group, Ltd. It covers one mailbox and the three safety pieces below. The rest of CASEY's production setup stays private.

## The three pieces

### 1. Two-role split

| Role | Can do | Cannot do |
| --- | --- | --- |
| **Drafter** | Read incoming mail. Write draft cards (`draft-card.schema.json`). | Send email or write to the human approval store. It holds **zero send permissions** on the mailbox. |
| **Authorized Sender** | Send a draft card after verifying a trusted human approval record and checking the Sent Items snapshot. | Write or edit drafts, or approve drafts on its own. |

Because send permission is removed from the Drafter rather than merely discouraged in a prompt, the Drafter cannot send mail directly.

### 2. Full-draft human approval (separate trust boundary)

Each draft is a **draft card**: the full incoming message plus the full outgoing reply, never a summary or a clipped excerpt.

- [`draft-card.schema.json`](draft-card.schema.json) defines the card structure.
- [`approval-board.html`](approval-board.html) is a static, local-only preview with three synthetic Example Books sample cards on `example.*` domains. Decisions stay in browser `localStorage`, and send approvals require a fingerprint.
- **Trust boundary:** In a live setup, store every human approval record in a location the Drafter cannot write. `sent_items_check.py check` **requires** `--approval <file>` and never trusts an approval block embedded inside the Drafter's card. `sent_items_check.py` verifies that `decided_by` is not the drafter, that `decided_at` is a valid ISO-8601 timestamp, and that `approved_content_sha256` matches the live canonical SHA-256 of the outgoing text. The fingerprint covers the recipient addresses compared in lowercase, the subject, body, thread, and `created_at`. Display names and letter case in addresses are not covered. A change to any covered field after approval breaks the match and requires a fresh human decision.

### 3. Sent Items duplicate check

[`sent_items_check.py`](sent_items_check.py) is a standalone Python 3.8+ script using only the standard library. It never connects to a mailbox or sends mail.

A Sent Items entry counts as a duplicate when it shares at least one recipient with the draft **and** matches the conversation (same `thread_id` or same normalized subject, ignoring `Re:` / `Fwd:` prefixes, list tags, spacing, and case) **and** either:

- answers the same incoming message (matching non-empty `in_reply_to`), or
- was sent at or after the draft card's `created_at` timestamp.

Earlier messages in the same thread do not block a new reply unless they already answered the same incoming message.

**Snapshot limitations:** Because this script checks a JSON snapshot of Sent Items, it blocks a repeat send only when the prior send is already present in that snapshot. Running two senders concurrently against the same stale export, or exporting Sent Items before a recent send appears, can still race. Export a fresh snapshot immediately before each send and serialize sends through a single Authorized Sender.

## Reproducible sample walkthrough

Run all three outcomes (`0` CLEAR, `2` DUPLICATE, `3` REFUSED) from the command line using the included sample files:

```bash
git clone https://github.com/wearecasey/email-approval-desk.git
cd email-approval-desk

# 1. Run the built-in unit tests
python3 sent_items_check.py selftest

# 2. Pending card (no human approval) -> exit 3 (DO NOT SEND)
python3 sent_items_check.py check examples/card-0001.json --approval examples/approval-0001-pending.json --sent examples/sent-items.json
echo "exit=$?"

# 3. Approved card already present in Sent Items snapshot -> exit 2 (ALREADY SENT)
python3 sent_items_check.py check examples/card-0002.json --approval examples/approval-0002.json --sent examples/sent-items.json
echo "exit=$?"

# 4. Pending card paired with a separate trusted human approval record -> exit 0 (CLEAR)
python3 sent_items_check.py check examples/card-0003.json --approval examples/approval-0003.json --sent examples/sent-items.json
echo "exit=$?"

# 5. Print the canonical SHA-256 fingerprint of any card
python3 sent_items_check.py fingerprint examples/card-0003.json
```

| Exit code | Meaning | Authorized Sender action |
| --- | --- | --- |
| `0` | Valid human approval, fingerprint matches, not in Sent Items snapshot | For a first attempt, send once, confirm in Sent Items and mark `sent`. For any uncertain earlier attempt, follow the reconciliation rules in the Authorized Sender instructions first. |
| `2` | Matching send already in Sent Items snapshot | Do not send; mark `blocked_duplicate` |
| `3` | Missing/invalid approval, self-approval, skipped, already sent, or fingerprint mismatch after approval | Do not send |
| `1` | Malformed input or invalid CLI arguments | Do not send |

### What happens in each case

| Situation | What the checker does | Exit code |
| --- | --- | --- |
| Approval still pending | Refused. Do not send. | `3` |
| A fingerprint-covered field changed after approval | Refused. The fingerprint no longer matches, so a fresh human decision is needed. | `3` |
| Matching email already recorded in the Sent Items snapshot | Blocked as a duplicate. Do not send. | `2` |
| Approved, unchanged draft with no matching send recorded | Cleared by the checker. If an earlier attempt is confirmed sent, stop. If still uncertain, do not send and tell the owner. If confirmed not sent, repeat the full approval and fresh-snapshot checks before retrying. See [`prompts/authorized-sender.md`](prompts/authorized-sender.md). | `0` |

## Using it with Grok Bot

To run this pattern on Grok Bot, create two separate bots with separate mailbox permissions:

1. **Drafter bot** - connect read-only mailbox access (no send tool) and load [`prompts/drafter.md`](prompts/drafter.md).
2. **Authorized Sender bot** - connect the single send tool for that mailbox and load [`prompts/authorized-sender.md`](prompts/authorized-sender.md).

Keep the human approval records in a folder or store that the Drafter cannot write.

## What this starter leaves out

This repo is intentionally thin. The rest of CASEY's production setup stays private.

## Files

| File | What it is |
| --- | --- |
| `README.md` | Setup guide, trust boundary, and CLI walkthrough |
| `draft-card.schema.json` | JSON Schema for one draft card |
| `approval-board.html` | Static local preview with full incoming + full draft and Send / Skip |
| `sent_items_check.py` | Zero-dependency approval and Sent Items snapshot checker |
| `prompts/drafter.md` | Generic Grok Bot instructions for the read-only Drafter |
| `prompts/authorized-sender.md` | Generic Grok Bot instructions for the Authorized Sender |
| `examples/card-0001.json` ... `card-0003.json` | Three synthetic Example Books sample cards |
| `examples/approval-0001-pending.json`, `approval-0002.json`, `approval-0003.json` | Separate trusted human approval samples for the walkthrough |
| `examples/draft-cards.json` | Combined sample cards array |
| `examples/sent-items.json` | Sample Sent Items snapshot |
| `.gitignore` | Standard Python/OS ignore rules |
| `LICENSE` | PolyForm Internal Use License 1.0.0 |

## License

PolyForm Internal Use License 1.0.0. You may use and change this for your own internal purposes. You may not distribute it. Copyright (c) 2026 CASEY Creative Group, Ltd. See [LICENSE](LICENSE).
