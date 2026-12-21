# Working on rustkeybase

## Scope and quality

- Prioritize confirmed problems that affect real use, especially lost
  work, wrong-account actions, privacy, delivery, and reliability.
- Keep fixes focused. Avoid unrelated features, cosmetic churn, and
  unnecessary abstractions. Stop a bug search when the important flows
  look sound and no substantial issues remain.
- Respect the requested scope. GUI-only reviews exclude CLI changes;
  source-only work means no building, running, or executing tests.
- Preserve safeguards for real accounts and responsible Keybase service
  use. Do not weaken existing protections to make a symptom disappear.

## Review and validation

- Review each change for correctness and regressions before committing
  or merging it. Use an independent reviewer for substantive fixes.
- Reproduce confirmed bugs and add meaningful regression coverage when
  practical. Run checks appropriate to the change; avoid tests that only
  mirror the implementation or unnecessary repeated checks.
- Use isolated local data and mock accounts by default. Real-account
  tests require authorization covering the accounts and actions. Live
  message recipients must be explicitly selected; never infer them.
- Keep credentials and private account data out of logs, fixtures,
  screenshots, and commits. Public synthetic credentials are test data.
- When changing the release binary or packaging, verify the portable
  build with `nix build .#portable` and check the packaged GUI when
  appropriate.
  Respect any source-only restriction instead of running these checks.
- Preserve unrelated user work and other agents' branches or worktrees.
  Coordinate shared builds and perform GUI tests in an isolated display.

## Commits

- Put each independent fix in a separate commit. Review and validate it
  before committing; do not combine unrelated fixes into one commit.
- Use a concise, imperative subject no longer than 72 columns. Separate
  the subject and body with a blank line.
- Hard-wrap commit-message prose at 72 columns, including validation
  paragraphs. Preserve paragraph breaks, list indentation, and meaning.
- Do not split literal commands, URLs, identifiers, or structured
  trailers when that would change or invalidate them. Rephrase prose to
  fit, and allow an overlong line only for an indivisible literal.
- Describe the concrete problem, resulting behavior, and relevant
  validation. Do not claim checks passed unless they actually ran.
- Rewrite history or force-push only when explicitly requested. Do not
  update unrelated branches or worktrees during a history rewrite.

## Product conventions to preserve

- The theme and app vault password are shared across accounts. Account
  vaults, caches, scheduled queues, notification privacy, avatar
  choices, and other account preferences remain isolated per account.
- The app password unlocks local storage; it is separate from the
  Keybase account password. Do not conflate the two in behavior or UI.
- Unread messages make chat titles bold. Orange dots represent important
  activity under the chat's desktop notification policy, including mute
  and channel-wide mention settings. Show account and Chat-tab
  indicators only when at least one chat has important activity;
  their counts may include other unread messages.
- Check readability in both light and dark themes. Match established
  Keybase message formatting and preserve normal keyboard behavior.
- Preserve deterministic fallback avatar colors and independent local
  and global search preferences. Reuse shared behavior where possible.
- Keep slash commands limited to innocuous current-chat actions such as
  mute and unmute. Use explicit UI controls for message routing,
  membership changes, and shared metadata changes.
