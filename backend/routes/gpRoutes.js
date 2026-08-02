const { Router } = require('express');
const { body, param, validationResult } = require('express-validator');
const { getDb } = require('../db/init');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = Router();

router.get('/', (req, res) => {
  const db = getDb();
  const gps = db.prepare('SELECT id, full_name, gmc_number, specialisation, surgery_name, surgery_address, phone, bio FROM gps WHERE active = 1').all();
  res.json(gps);
});

router.get('/:id', [param('id').isInt({ min: 1 })], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const db = getDb();
  const gp = db.prepare('SELECT id, full_name, gmc_number, specialisation, surgery_name, surgery_address, phone, bio FROM gps WHERE id = ? AND active = 1').get(parseInt(req.params.id));
  if (!gp) return res.status(404).json({ error: 'GP not found' });
  res.json(gp);
});

router.get('/:id/slots', [param('id').isInt({ min: 1 })], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const db = getDb();
  const today = new Date().toISOString().split('T')[0];
  const slots = db.prepare(
    'SELECT id, slot_date, slot_time, duration_minutes, is_booked FROM availability_slots WHERE gp_id = ? AND slot_date >= ? AND is_booked = 0 ORDER BY slot_date, slot_time'
  ).all(parseInt(req.params.id), today);
  res.json(slots);
});

router.get('/:id/schedule', requireAuth, requireRole('gp', 'admin'), (req, res) => {
  const db = getDb();
  const gpRecord = db.prepare('SELECT id FROM gps WHERE id = ?').get(parseInt(req.params.id));
  if (!gpRecord) return res.status(404).json({ error: 'GP not found' });

  if (req.user.role === 'gp') {
    const gpUser = db.prepare('SELECT id FROM users WHERE id = ? AND role = ?').get(req.user.sub, 'gp');
    if (!gpUser) return res.status(403).json({ error: 'Forbidden' });
  }

  const { date } = req.query;
  let query = `
    SELECT a.id, a.booking_reference, a.appointment_date, a.appointment_time, a.reason, a.status,
           u.full_name as patient_name, u.nhs_number, u.phone as patient_phone
    FROM appointments a
    JOIN users u ON a.patient_id = u.id
    WHERE a.gp_id = ?
  `;
  const params = [parseInt(req.params.id)];
  if (date) { query += ' AND a.appointment_date = ?'; params.push(date); }
  query += ' ORDER BY a.appointment_date, a.appointment_time';

  const appointments = db.prepare(query).all(...params);
  res.json(appointments);
});

router.put('/:apptId/notes', requireAuth, requireRole('gp', 'admin'), [
  param('apptId').isInt({ min: 1 }),
  body('consultation_notes').trim().isLength({ max: 5000 })
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const db = getDb();
  const appt = db.prepare('SELECT * FROM appointments WHERE id = ?').get(parseInt(req.params.apptId));
  if (!appt) return res.status(404).json({ error: 'Appointment not found' });

  db.prepare('UPDATE appointments SET consultation_notes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .run(req.body.consultation_notes, appt.id);

  res.json({ message: 'Notes updated' });
});

module.exports = router;
