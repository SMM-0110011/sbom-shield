# Git workflow (for the "Git history" checklist item)

The zip does not contain a `.git` folder: commit history has to be your own, made as you actually work.
A suggested routine:

```bash
git init
git add . && git commit -m "chore: import SBOMShield 2.9.0 baseline"
git switch -c feature/<what-you-are-changing>
# make one small change, run: (cd server && npm test) && (cd client && npm run lint)
git add -p && git commit -m "fix(auth): <what and why>"
git switch main && git merge --no-ff feature/<name>
```

- One idea per commit, a message that says *what* and *why*.
- Never commit `.env` (it is in `.gitignore`); commit `.env.example` only.
- Push to GitHub so `.github/workflows/ci.yml` runs the tests, lint, build and the real-MongoDB integration tests for you.
