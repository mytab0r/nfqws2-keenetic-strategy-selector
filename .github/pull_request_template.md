<!-- PR Checklist -->

## Tests

- [ ] All required CI checks pass (rust, frontend, contracts, test)
- [ ] New tests added where behavior changed
- [ ] Mutation evidence: red→green proven (test fails before fix, passes after)
- [ ] Self-review and contract check passed (`scripts/agent/review.py`: scope, forbidden paths, evidence, `SELF_REVIEW:`)
- [ ] PR checklist complete (all boxes ticked; automerge does not merge with unchecked items)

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