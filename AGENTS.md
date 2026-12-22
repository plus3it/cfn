# Agent Instructions

Before starting any task in this repository:

1. Run `make agents/sync`. It writes the shared Plus3 IT instructions for this repository's tardigrade-ci version to `.agents/plus3it/AGENTS.md`.
2. Read `.agents/plus3it/AGENTS.md` and follow it together with this file. If the sync fails, tell the user, and don't guess the conventions.

These rules always apply, even without the shared instructions:

- Don't push, open pull requests, publish releases, or apply infrastructure changes unless the user asks. List those steps for a person in your final report.
- Don't edit files under `.agents/plus3it/`; they are generated and overwritten by the sync.

@.agents/plus3it/AGENTS.md


## Repository-specific

### Purpose

This repository holds CloudFormation templates for AWS infrastructure: networking (NAT and multi-tier VPC layouts), Active Directory directory services, a Microsoft SQL Server Always On Availability Group, an RDS MySQL audit plugin, an Elasticsearch domain, and a remote desktop file server. It also holds the PowerShell and shell scripts that the instances download and run, reusable CloudFormation snippets, and a parameter map and readme for the SQL Server template.

It is not a Terraform repository, so the Terraform conventions in the shared instructions do not apply. The templates reference scripts and the parameter map through `https://raw.githubusercontent.com/plus3it/cfn/master/...` URLs, so a merged change to a script is what instances download.

### What not to run

- `make deploy`: it runs `aws s3 sync --delete` against `s3://$(BUCKET)/$(PREFIX)` and then tags every object under that prefix. A person runs it, with `BUCKET` and `PREFIX` set.
- Do not create, update, or delete CloudFormation stacks from these templates. A person does that.

List these as steps for a person in your final report.

### Checks you can run

- `make lint`: runs the tardigrade-ci lint targets, including `cfn/lint` (`cfn-lint` on every `*.template.cfn.*` file).
- `make cfn/lint`: runs only the CloudFormation lint.
- `make cfn/version`: checks that each `*.template.cfn.*` file has `Metadata.Version` equal to `current_version` in `.bumpversion.cfg`. It needs `yq`.

### Files

- `templates/` — CloudFormation templates, named `<name>.template.cfn.json`. The `cfn/lint` and `cfn/version` targets find them by the `*.template.cfn.*` pattern.
- `snippets/` — reusable CloudFormation snippets (`*.snippet.cfn.yaml`). They are not matched by the `cfn/lint` pattern.
- `scripts/` — PowerShell and shell scripts, and three PowerShell DSC module archives (`xactivedirectory`, `xcomputermanagement`, `xnetworking`), that the templates fetch by URL.
- `parameter-maps/db_mssql_alwayson.params.cfn.json` — parameter map for `templates/db_mssql_alwayson.template.cfn.json`.
- `readmes/db_mssql_alwayson.readme.md` — deployment guide for the SQL Server Always On template.
- `.requirements/` — `cfn-lint.txt` and `cfn-version-check.txt`; the only reference to them in this repository is the `pip` entry in `.github/dependabot.yml`.
- `Makefile` — includes tardigrade-ci and adds `deploy` and `cfn/version`.

### Testing

There are no tests an agent can run: the repository has no test directory and no test workflow. Run `make lint` and `make cfn/version`.

### CI/CD

- `.github/workflows/lint.yml` ("Run lint and static analysis checks"): runs on every pull request. It calls the reusable `lint.yml` in `plus3it/actions-workflows`, pinned to commit `8843b0ea620fa522f6accfdf37bb9dc488a77ed5` (tag `1.12.0` contains it). That workflow runs `make docker/run target="lint"` and runs actionlint on the workflow files.
- `.github/workflows/validate.yml` ("Validate the project version"): runs on every pull request. It runs `make cfn/version` on the runner.

### Releases

`.bumpversion.cfg` has `commit = True` and `tag = False`, with `tag_name = {new_version}`. `make bumpversion/<part>` commits the bump with the message "Bumps version to {new_version}". It updates the `Version` string in the `Metadata` of every template listed under a `[bumpversion:file:...]` section. When you add a template, add a matching section, or `make cfn/version` fails.

There is no `CHANGELOG.md` and no `release.yml`, so skip the changelog step in "Before you finish". Existing tags are plain versions with no `v` prefix, for example `0.5.1`. No workflow in this repository creates them. List the tag as a step for a person in your final report.
