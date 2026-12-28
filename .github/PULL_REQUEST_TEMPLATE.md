## Summary
Describe what changed and why.

## Verification
- [ ] `cd backend && npx tsc --noEmit && npm test`
- [ ] `cd backend && bash windows-agent/build.sh && bash posix-agent/build.sh` (if agent code changed)
- [ ] `cd frontend && npx tsc -b && npm run lint && npm run build` (if frontend code changed)
- [ ] `bash -n install.sh && bash -n uninstall.sh` (if shell scripts changed)
- [ ] Docs / wiki notes updated if behavior, schema, or API changed

## Security & Compatibility
- Confirm no secrets, keys, or tokens are committed.
- Note any schema version or breaking API changes.
