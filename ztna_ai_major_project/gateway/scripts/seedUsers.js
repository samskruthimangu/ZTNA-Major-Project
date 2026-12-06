const bcrypt = require('bcryptjs');
const { connectDB, disconnectDB } = require('../src/config/db');
const User = require('../src/models/User');
const { generateBase32Secret } = require('../src/services/totpService');

async function seed() {
  await connectDB();

  const users = [
    {
      username: 'alice',
      email: 'alice@enterprise.local',
      password: 'Employee@2026!',
      role: 'EMPLOYEE',
      department: 'Engineering',
      knownDevices: ['workstation-alice-01', 'workstation-default'],
      mfaEnabled: true,
    },
    {
      username: 'bob',
      email: 'bob@enterprise.local',
      password: 'Manager@2026!',
      role: 'MANAGER',
      department: 'Operations',
      knownDevices: ['workstation-bob-01', 'workstation-default'],
      mfaEnabled: false,
    },
    {
      username: 'socadmin',
      email: 'socadmin@enterprise.local',
      password: 'Admin@2026!',
      role: 'ADMIN',
      department: 'Security Operations',
      knownDevices: ['soc-console-01', 'workstation-default'],
      mfaEnabled: true,
    },
  ];

  for (const u of users) {
    const existing = await User.findOne({ username: u.username });
    if (existing) {
      console.log(`[seed] User '${u.username}' already exists (${existing.role}).`);
      continue;
    }
    const passwordHash = await bcrypt.hash(u.password, 10);
    const totpSecret = u.mfaEnabled ? generateBase32Secret(20) : null;
    await User.create({
      username: u.username,
      email: u.email,
      passwordHash,
      role: u.role,
      department: u.department,
      knownDevices: u.knownDevices,
      totpSecret,
      mfaEnabled: u.mfaEnabled,
    });
    console.log(`[seed] Created user '${u.username}' (${u.role})`);
  }

  await disconnectDB();
}

seed().catch((err) => {
  console.error('[seed] Error:', err);
  process.exit(1);
});
