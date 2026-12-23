### Fixed

- `history_card/2` readers (Python, Rust, Go, TypeScript) refuse a card that
  lists the same signed checkpoint twice, or an equal-size checkpoint that does
  not name the one before it, with the new finding `checkpoint_not_successor`
  (ER -05 §8.1.2 check 4, not yet posted; the posted -04 accepts these cards)
  ([#1089](https://github.com/action-state-group/agent-action-capsule/issues/1089)).
  Cards whose log grows at every step are unaffected. No time order is
  required. In Rust,
  `history_card::FINDINGS` is now 12 entries long.
