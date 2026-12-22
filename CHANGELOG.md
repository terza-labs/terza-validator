# Changelog

## 0.2.0 - 2026-12-22

### Changed
- Lower probe spend, about a third of 0.1, from fewer hard, media and video probes.
- Evidence follows the hotkey, model and price, so a quote renewal or a new application
  revision at the same price no longer resets a miner's score. A price change still does.
- An offer missing from the directory for up to 15 minutes keeps its score.
- Basic probes allow 2,048 output tokens, so reasoning models are not cut off.

### Fixed
- A restart during a weight submission no longer blocks every later submission. The next
  round settles the interrupted one from the chain.
- The signed directory may be up to 2 MiB. A long offer list no longer stops every round.

### Added
- MIT license.

Scoring stays at version 5. The configuration and state directory are unchanged.
