### Fixed

- `history_card/2` readers (Python, Rust, Go, TypeScript) refuse a card that
  lists a checkpoint again after one of the same log size, with the new finding
  `checkpoint_not_successor`: no two entries carry the same signed checkpoint,
  and an entry of the same `log_size` as the one before it claims that size as
  `prev_size` and that checkpoint's commitment as `prev_commitment`
  (ER -05 §8.1.2 check 4)
  ([#1089](https://github.com/action-state-group/agent-action-capsule/issues/1089)).
  Cards whose log grows at every step are unaffected. No time order is
  required. In Rust,
  `history_card::FINDINGS` is now 12 entries long.
