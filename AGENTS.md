## Git push rule
When I say "push on github":
- Run git status and show me the changed files.
- Stop and warn me if there are secrets, .env files, keys, certificates,
  captured traffic, database files or evidence uploads.
- Otherwise git add, commit with a clear message, and push the current
  branch to origin.
- Never force push or rewrite history.
- Never commit or push unless I say "push on github".
