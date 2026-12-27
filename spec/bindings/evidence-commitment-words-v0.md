# Evidence commitment: plain words per item (v0)

Informative. A page or tool that shows an evidence commitment draws these two lines beside each
item name the commitment lists: what a reader gets, and what that shows and does not show. The table
changes no format, and nothing here is part of the signed file. The carriers are in
[evidence-commitment-carriers-v0](evidence-commitment-carriers-v0.md); the items are those of the
Agent Evidence Request draft.

| Item | What you get | What it shows and does not show |
|---|---|---|
| `checkpoints` | You get the seller's signed snapshots of its log, in order, with any outside receipts for them. No records. | It shows what the log committed to. It does not show what any record says, or that the seller recorded everything. |
| `history_card/2` | You get a sample of those snapshots, each with a proof that it extends the one listed before. No record content. | It shows the listed snapshots are one history. It does not show what happened in any deal, or that the seller recorded everything. |
| `full_history` | You get every record the seller holds in this log. | It shows what the seller recorded. It does not show that a record is true, or that the seller recorded everything. |

Also shown, wherever they apply:

- Beside `answers_within`: "Its own promise. Nothing enforces it."
- After a commitment: "Signed on <date>. No newer one was found here." A page does not say a
  commitment is current or valid: an old file cannot say whether a newer one replaced it.
