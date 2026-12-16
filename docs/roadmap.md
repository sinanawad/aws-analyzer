# Where this is going

## What could come next
1. **Progress you can show.** "Since the last scan: 14 resources gone, $210 a month saved."
2. **A summary to share.** A short Markdown report for chat or a ticket, with an option to hide names and IDs.
3. **Who launched it, inside the guided mode**, instead of as a separate command.
4. **Scan only regions that cost money**, taken from billing, and list the ones skipped.
5. **EC2 Fleet launches** in `why`, which CloudTrail records differently.

## How teammates would use it
- **Now:** each person installs it with `uv tool install git+https://github.com/sinanawad/aws-analyzer` and uses their own AWS sign-in.
- **Shared settings:** let a team keep its machine rules and keep list in one YAML file, passed with `--config`. Keep that file in a
  private repository, because it names real resources.
- **Later:** one scheduled run with a read-only role, posting a short summary to chat when something changes. This
  replaces everyone scanning separately, and is what catches a spike while it is still happening.

## Rules to keep
- It never changes AWS. People run the commands themselves.
- Real account data never goes in this repository: no account IDs, resource IDs, hostnames or saved reports.
- A partial scan never looks like a clean one.
