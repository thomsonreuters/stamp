# Source-provenance contract

This contract defines what the `source-provenance` attestor builds in `stamp`
and the trust boundary around its predecessor input. It implements the
source-provenance predicate in `github-source-attestations.md` §3.2; it does
not implement the GitHub App, signature verification, signing, or publication.

## Attestor input and output

The attestor is invoked with a merged pull request, an explicit `landing-kind`
(`promotion` or `integration`), and a `predecessor-statement` file. It collects
the pull request, landed commit, reviews, applicable rulesets, and rule-suite
evidence in one snapshot. The predicate is bound to the landed commit. Its
reviewed-head edge comes from the authenticated pull-request `head.sha`; an
integration landing also records the landed commit's first parent as the
continuity parent.

The predecessor must be a single-subject in-toto statement whose predicate is
either `source-onboarding/v1` or `source-provenance/v1`. The attestor validates
the statement envelope, predicate type and shape, subject, and repository/ref
binding to the pull request's base branch. For a genesis onboarding statement,
`tier` and `requiredApprovals` become `claimedTier` and
`claimedRequiredApprovals`. For a provenance predecessor, those two claimed
values are copied forward unchanged. Missing, malformed, unsupported, or
mismatched predecessor evidence fails generation; live branch settings are
never used as a fallback.

## Verification boundary

The caller is responsible for verifying the predecessor's signature and
trusted signer before passing its statement to `stamp`. The attestor only
checks the statement's content; it does not claim that the statement was
signed or that its signer is trusted. The producer must fail closed if that
verification has not succeeded.

`stamp` emits an unsigned statement. The centrally controlled producer owns
the GitHub App event handler, signer selection, signing, publication, and
verification of the predecessor. No repository build or development workflow
may supply an unverified predecessor or obtain the source-attestation signer.

## Pilot limits

The pilot reads GitHub rulesets only. Classic branch-protection-only
repositories do not have complete control evidence and must fail closed.
Rule-suite evidence can cross-check a passing evaluation for the landed commit
and base ref, and for integrations can cross-check its `before_sha` against the
continuity parent. It does not identify which ruleset was evaluated or its
approval parameters. A 404 is recorded as unavailable and does not block
generation.

Identity landings fail closed because a reviewed-head edge would self-reference
the landed commit. Multi-commit rebase integrations are unsupported because
the prior base tip cannot be determined without traversing history. Bypass
modes/scopes taxonomy remains deferred; observed grants are preserved as
provided by the shared controls reader.
