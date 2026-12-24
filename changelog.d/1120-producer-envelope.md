### Fixed

- **Producer envelope findings are the same with scitt-cose 0.8.0** (#1120). 0.8.0 refuses a protected header integer outside 64 signed bits while decoding, so `verify_producer_envelope` reported `envelope_malformed` where the vectors name the broken member. The envelope was refused either way.
