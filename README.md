# aws-analyzer

Finds AWS resources that look like wasted money, and explains why the bill jumped.
It only reads. It prints the commands to clean up, and you decide whether to run them.

- **Likely waste:** idle and stopped machines, unattached disks, unused addresses, idle load balancers, NAT
  gateways and databases, with the exact command to remove each one.
- **Why did my bill jump?** Days that cost far more than usual, the machine type and region behind them, and who
  launched those machines.
- **Machines that should be gone by now.** It learns how long each kind usually lives, and reports the ones still
  running hours later instead of days.
- **Quiet costs:** disks faster than they need to be, logs kept forever, and traffic that could be free.
- **Monthly cost** for up to 38 months.

## Install

Needs [uv](https://docs.astral.sh/uv/), which also installs Python 3.12 or newer if you lack it.

    uv tool install git+https://github.com/sinanawad/aws-analyzer

Then try it with made-up data. This needs no AWS account:

    aws-analyzer --tui --demo   # guided walkthrough
    aws-analyzer --demo         # printed report

## Connect your account

1. In IAM, create a policy from `iam-policy.json` (read-only) and attach it to a new user, e.g. `aws-analyzer`.
2. Create an access key for that user and put it in `~/.aws/credentials`:

       [aws-analyzer]
       aws_access_key_id = ...
       aws_secret_access_key = ...

   Then run `chmod 600 ~/.aws/credentials`.
3. For cost history, open Cost Explorer once in the AWS console. For up to 38 months instead of 14, turn on
   "Multi-year data at monthly granularity" in the Cost Management preferences.

If your team signs in with AWS SSO, use that profile instead of creating a user and key. Any profile with the
permissions in `iam-policy.json` works.

## Run

    aws-analyzer --tui                             # guided walkthrough: pick a profile and go
    aws-analyzer --profile aws-analyzer            # everything
    aws-analyzer scan --profile aws-analyzer       # wasteful resources only
    aws-analyzer history --profile aws-analyzer    # monthly cost only
    aws-analyzer why YYYY-MM-DD --profile aws-analyzer    # who launched the machines running that day
    aws-analyzer learn --profile aws-analyzer      # draft a settings file for your account
    aws-analyzer guard --profile aws-analyzer      # quick check of what is running now, for a scheduler

Useful options: `--region eu-west-1` (repeatable), `--all` (full lists), `--json` (for scripts, with `scan` and `guard`),
`--command-profile admin` (adds `--profile admin` to the commands it prints).

In the guided walkthrough, choosing a finding shows what is known about it (when it was created, what it
costs a day, roughly what it has cost so far), what to check before removing it, and commands that only
read. `o` opens the resource in the AWS console and `l` copies its link. The Limits step shows the same
check as `guard`.

Each Cost Explorer request costs $0.01. Costs are read at most once a day, usually for $0.03 to $0.10, and kept in
`~/.local/share/aws-analyzer` and `~/.cache/aws-analyzer`.

`why` without a date explains the newest jump. It reads launch records from CloudTrail, which AWS keeps for 90 days
and limits to two requests a second, so a busy account takes several minutes. If there are too many to read, it says
the answer is a sample.

## Teach it about your account

Out of the box it knows nothing about your machines. Everything specific to you goes in one YAML file:
kinds of machine and how long each should live, machines to leave alone, regions, profiles and limits.

    aws-analyzer learn --profile aws-analyzer > draft.yaml

`learn` groups your instances by their tags and by the fixed part of their names (`web-3f9a1c-2` becomes
`web-*`), and works out how long each kind normally lives. It prints a draft and saves nothing. Check it, then
save it as `~/.config/aws-analyzer/config.yaml`. A busy account takes a few minutes, because AWS limits how fast
launch history can be read. Without `cloudtrail:LookupEvents` it still works, from less evidence.

```yaml
machines:
  - name: Build agents
    match: ["build-agent-*", "role=ci"]
    max_age_hours: 12
    usual_hours: 0.5    # 9 in 10 are gone by then; ones well past it are reported early
    disposable: true    # safe to lose: allows a terminate command once idle for 7 days
keep:
  - match: "bastion-*"
    reason: Emergency access
```

`aws-analyzer --example-config` prints every setting with its default. Keep your file private: it names
real resources. A team can share one from a private repository with `--config`.

## Catch a runaway while it is happening

`scan` judges machines by how long they have been idle, and the bill arrives a day late. Neither notices
a job that is launching far too many machines right now. `guard` does: it lists what is running, prices it by
the hour and compares it with limits you set. It takes seconds, reads no metrics or billing, and needs no
extra permissions.

```yaml
machines:
  - name: Build agents
    match: ["role=ci"]
    alerts:
      - {usd_per_hour: 5}             # together they cost $5 an hour or more
      - {after_hours: 2, count: 5}    # five or more have been running for two hours
      - {after_hours: 6, count: 1}    # any one has been running for six hours

alerts: [{usd_per_hour: 20}]          # every running machine in the account together
```

A limit with `after_hours` looks only at machines that have been running that long, so
`{after_hours: 1, usd_per_hour: 5}` ignores a short burst. Each machine counts towards its first matching
rule only, and machines on the keep list count too. Compute only: disks and addresses are left out.

Run it every few minutes from a scheduler, somewhere other than the system it watches, and notify someone
on any exit code but 0:

| Exit | Meaning |
|---|---|
| 0 | Everything was read and nothing is over its limits |
| 1 | Could not run: bad settings, no credentials, or no limits set |
| 2 | Part could not be read, such as a region or a price that a limit needs, and no limit was reached in the rest |
| 3 | A limit was reached. `"complete"` in the JSON says whether everything was read |

The output names your rules and gives counts, types, regions and dollars an hour. It leaves out account
IDs, instance names and tags, so it is safe to post in a chat. `--show-ids` adds the instance IDs. `guard`
keeps no state: sending an alert once, and saying when it has cleared, is up to the scheduler. A machine
that has been up a long time may still be busy, so check before stopping anything.

## When it prints a removal command

- **Running machines:** only when a rule you wrote says `disposable: true`, and it was idle for at least 7 days without
  a gap. A disk set to outlive its machine gets a delete command only with such a rule too.
- **Stopped machines:** after being stopped for at least 7 days, with or without a rule. Terminating one also deletes
  its ordinary disks, so check for data first.
- **Everything else:** unattached disks, unused addresses, and things with no traffic.
- **Never** for machines that belong to an Auto Scaling group or a fleet, or disks that Kubernetes created.

Rules match more than names: a key pair, security group, instance profile or tag also counts. The report says what
matched.

## Develop

    git clone https://github.com/sinanawad/aws-analyzer && cd aws-analyzer
    uv run aws-analyzer --demo
    uv run pytest
    uv run ruff check .

## Licence

Apache 2.0. See `LICENSE`.
