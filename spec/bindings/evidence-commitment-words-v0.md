# Evidence commitment: plain words per item (v0)

Informative. A page or tool that shows an evidence commitment draws these two lines beside each
item name the commitment lists: what a reader gets, and what that shows and does not show. The table
changes no format, and nothing here is part of the signed file. The carriers are in
[evidence-commitment-carriers-v0](evidence-commitment-carriers-v0.md); the items are those of the
Agent Evidence Request draft.

The lines say "the responder", as the carriers text does. A page may put its own word for that party
in its place (a shop page may say "the seller").

| Item | What you can ask for | What it shows and does not show |
|---|---|---|
| `checkpoints` | You can ask for signed snapshots of one log, with any outside receipts for them. No records. The responder may refuse. | Once checked, an answer shows what the log committed to. It does not show what any record says, or that everything was recorded. |
| `history_card/2` | You can ask for a sample of signed snapshots of one log, with any outside receipts, each after the first with a proof that it extends the one listed before. No record content. The responder may refuse. | Once checked, it shows the listed snapshots are one history. It does not show what happened in any deal, or that everything was recorded. |
| `standard_history/6` | You can ask for one History card: counts from one log, over a stated time window, of how its deals turned out and their disputes, the returns the responder made as a buyer, and the deliveries it owed as a seller. No names or items; money appears only as size ranges. The responder may refuse. | The counts are the responder's own. They are recomputed only by someone given the records behind them. The card does not show what happened in any one deal, or that everything was recorded. |
| `full_history` | You can ask for every original record of one log, up to the snapshot the answer names. The responder may refuse. | Once checked against that snapshot, an answer shows what the log held up to it. It does not show that a record is true, or that everything was recorded. |

Also shown, wherever they apply:

- Beside `answers_within`, the time the responder says a requester should wait: "Its own promise. Nothing enforces it."
- After a commitment: "Signed on <date>." and, only where the reader found no newer version in what
  it read, "No newer one was found here." A page does not say a commitment is current or valid: an
  old file cannot say whether a newer one replaced it. Where it read two versions with the same date
  and different content, it also says they conflict.
