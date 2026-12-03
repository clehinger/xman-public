# AWS account guard

Canonical implementation: `aws-account-guard.py`; account/profile registration:
`aws-accounts.json`. Both clients invoke `--hook`; the existing local `aws` wrapper
invokes `--aws`. There is no second account table.

| Repository | Required account | Configured CLI default profile |
|---|---|---|
| ConnectedMindWorkspace | 600333647428 | connectedmind |
| FounderScreen | 886682668458 | founderscreen |
| Other explicitly registered active repositories | 486553676298 | darice |

A registration may list `additional` accounts, each with its own profile. Such an
account applies only when that profile is selected explicitly (`--profile` or
`AWS_PROFILE`); default routing and every other profile keep the primary account.
Foundry lists 600333647428 (`connectedmind`) for its `connectedmind` instance
(Foundry decision 0029; Christian approved on 2026-11-23).

Synphant-Substrate is active. Synphant, Synphant-Brain and Synphant-Brain-V3 are
deployment-disabled. Unknown repositories do not inherit the 48 account. Linked
worktrees resolve through git's common directory; names or substrings are not identity.

The CLI wrapper retains configured per-repository defaults only when no profile was
selected. It never overrides a supplied profile, changes credentials after a failure,
or tries another profile. It checks the actual STS Account with the same environment
and explicit profile selection before delegating the original arguments to the
configured real CLI. Wrong/unavailable identity prevents the underlying operation.
Previously blocked legacy profiles remain blocked for guarded operations. Pure identity
inspection, CLI metadata and SSO login/logout remain available for diagnosis/recovery.

The hook checks direct AWS calls and named deployment/setup/provision/configure/migrate/
seed/destroy/retire/teardown script or package entrypoints. It handles literal profile
flags, inline environment assignments, exports, directory changes and ordinary chained
commands. It denies unsupported dynamic AWS shell contexts. Non-AWS work does not
trigger an AWS lookup. In a direct Cargo or `rustup run <toolchain> cargo`
check/build/test/clippy command, the literal `--features aws` value before `--`
is compiler input; it does not trigger credential lookup. Other AWS launcher
arguments and real AWS commands in a shell chain still receive the existing checks.
It returns neutral success or a denial, without granting an
approval or rewriting the user's command. Deployment scripts start with the caller's
selected credentials; set AWS_PROFILE explicitly when needed. Script-internal profile
changes are checked again when they invoke the guarded `aws` CLI. A deployment launch
with conflicting CLI/SDK profile variables is refused. If a script accepts a profile
argument, its launch credentials are checked independently as well.

Cross-repository script launches are refused; use the script's owning checkout.
Foreign-account ARNs and explicit account-id/registry-id targets are refused.
Known endpoint overrides and unsigned calls cannot attest identity and are refused.

## Boundary

This is an accidental-wrong-account safeguard, not a universal authorization boundary.
It does not inspect arbitrary SDK program bodies or enforce commands that deliberately
bypass the guarded CLI inside a script. A pre-tool hook sees launch credentials, not
future SDK credential changes. Existing deployment-script protections remain intact;
this migration does not edit ConnectedMind deployment scripts or authorize deployment.

## Verification

`python3 hooks/shared/aws-account-guard.test.py` covers all three accounts, linked
worktrees, wrong/inherited/inline profiles, failed identity with no retry, actual CLI
process delegation, script/package preflight, cross-repo launches, archived/unknown
repos, and benign work. Controlled native Claude/Codex tests use a provider that cannot
perform cloud operations. Live checks invoke STS only; no deployment is part of testing.
