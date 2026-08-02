const bcrypt = require('bcryptjs');
const { getDb } = require('./init');

function seed() {
  const db = getDb();

  const gpCount = db.prepare('SELECT COUNT(*) as c FROM gps').get();
  if (gpCount.c > 0) return;

  const gps = [
    { full_name: 'Dr. Sarah Mitchell', gmc_number: 'GMC1234567', surgery_name: 'Elm Tree Surgery', surgery_address: '12 Elm Street, London, SW1A 1AA', phone: '020 7946 0100', bio: 'GP with 15 years experience in primary care.' },
    { full_name: 'Dr. James Okafor', gmc_number: 'GMC2345678', surgery_name: 'Riverside Medical Centre', surgery_address: '45 River Road, Manchester, M1 2AB', phone: '0161 496 0200', bio: 'Specialises in chronic disease management.' },
    { full_name: 'Dr. Priya Sharma', gmc_number: 'GMC3456789', surgery_name: 'Hillview Practice', surgery_address: '8 Hill View, Birmingham, B1 3CD', phone: '0121 496 0300', bio: 'Womens health and family medicine specialist.' }
  ];

  const insertGp = db.prepare(
    'INSERT INTO gps (full_name, gmc_number, surgery_name, surgery_address, phone, bio) VALUES (?, ?, ?, ?, ?, ?)'
  );
  for (const gp of gps) {
    insertGp.run(gp.full_name, gp.gmc_number, gp.surgery_name, gp.surgery_address, gp.phone, gp.bio);
  }

  const today = new Date();
  const insertSlot = db.prepare(
    'INSERT OR IGNORE INTO availability_slots (gp_id, slot_date, slot_time, duration_minutes) VALUES (?, ?, ?, ?)'
  );
  const times = ['09:00', '09:10', '09:20', '09:30', '10:00', '10:10', '10:20', '10:30', '11:00', '11:10'];
  for (let gpId = 1; gpId <= 3; gpId++) {
    for (let d = 1; d <= 7; d++) {
      const date = new Date(today);
      date.setDate(today.getDate() + d);
      const dateStr = date.toISOString().split('T')[0];
      for (const t of times) {
        insertSlot.run(gpId, dateStr, t, 10);
      }
    }
  }

  const adminHash = bcrypt.hashSync('Admin1234!', 12);
  const patientHash = bcrypt.hashSync('Patient1234!', 12);
  const gpHash = bcrypt.hashSync('Doctor1234!', 12);

  const insertUser = db.prepare(
    'INSERT OR IGNORE INTO users (username, email, password_hash, role, nhs_number, full_name, date_of_birth, phone, registered_gp_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );

  insertUser.run('admin', 'admin@nhsdemo.local', adminHash, 'admin', null, 'Admin User', null, null, null);
  insertUser.run('dr.mitchell', 'sarah.mitchell@nhsdemo.local', gpHash, 'gp', null, 'Dr. Sarah Mitchell', null, '020 7946 0100', null);
  insertUser.run('dr.okafor', 'james.okafor@nhsdemo.local', gpHash, 'gp', null, 'Dr. James Okafor', null, '0161 496 0200', null);
  insertUser.run('dr.sharma', 'priya.sharma@nhsdemo.local', gpHash, 'gp', null, 'Dr. Priya Sharma', null, '0121 496 0300', null);
  insertUser.run('john.smith', 'john.smith@patient.local', patientHash, 'patient', '943 476 5919', 'John Smith', '1985-03-15', '07700 900100', 1);
  insertUser.run('emily.jones', 'emily.jones@patient.local', patientHash, 'patient', '943 476 5920', 'Emily Jones', '1990-07-22', '07700 900101', 2);
  insertUser.run('robert.brown', 'robert.brown@patient.local', patientHash, 'patient', '943 476 5921', 'Robert Brown', '1978-11-05', '07700 900102', 1);
  insertUser.run('sarah.wilson', 'sarah.wilson@patient.local', patientHash, 'patient', '943 476 5922', 'Sarah Wilson', '2000-01-30', '07700 900103', 3);
}

module.exports = { seed };
