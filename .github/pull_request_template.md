<!-- PR Checklist -->

## Tests

- [ ] All required CI checks pass (rust fmt, clippy, core tests; frontend build:compact)
- [ ] New tests added where behavior changed
- [ ] Mutation evidence: reverted the change locally and watched the new test fail

## Security

- [ ] No secrets, tokens, or credentials in the diff
- [ ] No hardcoded IPs, endpoints, or keys

## Changelog

- [ ] Changelog entry added for user-visible changes (CHANGELOG.md)

## Files Touched

<!-- List the main files/directories modified -->
- 

---

**Agent branch**: `task/<short-slug>`  
**Target**: `n2s`  
**Auto-merge**: Enable only when all checks are green