import { start } from './lab.mjs';

const lab = await start({ hybrid: process.argv.includes('--hybrid') });
try {
  const read = lab.client('member');
  lab.policy.grant(lab.member, Date.now() + 60000);
  const before = await read();
  lab.policy.revoke(lab.member);
  const after = await read();
  console.table([before, after]);
  console.log('Protected reads:', lab.reads());
} finally {
  await lab.close();
}
