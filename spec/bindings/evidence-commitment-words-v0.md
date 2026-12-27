# Evidence commitment: plain words per item (v0)

Informative. A page or tool that shows an evidence commitment draws these two lines beside each
item name the commitment lists: what a reader gets, and what that shows and does not show. The table
changes no format, and nothing here is part of the signed file. The carriers are in
[evidence-commitment-carriers-v0](evidence-commitment-carriers-v0.md); the items are those of the
Agent Evidence Request draft.

The lines say "the responder", as the carriers text does. A page may put its own word for that party
in its place (the ARD demo says "the seller").

| Item | What you can ask for | What it shows and does not show |
|---|---|---|
| `checkpoints` | You can ask for the responder's signed snapshots of its log, with any outside receipts for them. No records. The responder may refuse. | An answer shows what the log committed to. It does not show what any record says, or that the responder recorded everything. |
| `history_card/2` | You can ask for a sample of the responder's signed snapshots of its log, with any outside receipts, each after the first with a proof that it extends the one listed before. No record content. The responder may refuse. | Once checked, it shows the listed snapshots are one history. It does not show what happened in any deal, or that the responder recorded everything. |
| `full_history` | You can ask for every record of one log, up to the snapshot the answer names. The responder may refuse. | An answer shows what the responder recorded up to that snapshot. It does not show that a record is true, or that the responder recorded everything. |

Also shown, wherever they apply:

- Beside `answers_within`: "Its own promise. Nothing enforces it."
- After a commitment: "Signed on <date>. No newer one was found here." A page does not say a
  commitment is current or valid: an old file cannot say whether a newer one replaced it.
