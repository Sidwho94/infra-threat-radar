# Security

## Reporting a problem in this code

Please open a private security advisory on this repository (Security → Report a vulnerability) rather than a public issue.

## What this repo must never contain

- Your organisation's inventory, site names, versions, findings, ticket keys, logs or database exports
- Scheduled-task prompts with real artifact links or task ids
- API keys, tokens or credentials of any kind (the radar needs none)

CI runs [gitleaks](https://github.com/gitleaks/gitleaks) on every push and pull request. If something sensitive is committed, rotate it first, then rewrite history. Deleting the file in a new commit is not enough.

## Design notes

- The page script never calls outside APIs or services (only optional CSS font links when allowed by the host). All research happens in scheduled tasks you control.
- Text from the web, from the database and from people is rendered as text (escaped), never as HTML.
- AI prompts tell Claude to treat that content as data, not instructions.
- Database rules restrict writes to findings and settings to the artifact's admins. Viewers with interact access can only add or update resolutions and log entries.
