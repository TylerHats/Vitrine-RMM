#!/usr/bin/env node
// Show or rotate the first-run setup code. Usage: vitrine-setup-code [show|regenerate]
import { ensureSetupCode, regenerateSetupCode, clearSetupCode, getSetupCodeFilePath } from '../services/auth/setupCode.js';
import { db } from '../db/index.js';

function adminExists(): boolean {
  try {
    const row = db
      .prepare("SELECT COUNT(*) as c FROM users WHERE password_hash IS NOT NULL AND password_hash != ''")
      .get() as { c: number };
    return row.c > 0;
  } catch {
    return false;
  }
}

const action = (process.argv[2] || 'show').toLowerCase();
if (adminExists()) {
  clearSetupCode();
  console.log('Setup is already complete: an administrator exists, so no setup code is needed.');
  process.exit(0);
}
if (action === 'regenerate' || action === 'new' || action === 'rotate') {
  const res = regenerateSetupCode();
  if (res.pinnedByEnv) {
    console.log(`The setup code is set by VITRINE_SETUP_CODE and can't be rotated here: ${res.code}`);
  } else {
    console.log(`New setup code: ${res.code}`);
    console.log('The previous code no longer works.');
  }
} else if (action === 'show') {
  console.log(`Setup code: ${ensureSetupCode()}`);
} else {
  console.log('Usage: vitrine-setup-code [show|regenerate]');
  console.log(`Code file: ${getSetupCodeFilePath()}`);
  process.exit(2);
}
process.exit(0);
