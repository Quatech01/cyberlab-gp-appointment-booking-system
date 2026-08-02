const { Router } = require('express');
const { body, param, validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const { getDb } = require('../db/init');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = Router();

function audit(db, userId, action, details, ip) {
  db.prepare('INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)').run(userId || null, action, details || null, ip || null);
}

router.post('/', requireAuth, [
  body('gp_id').isInt({ min: 1 }),
  body('slot_id').isInt({ min: 1 }),
  body('reason').optional().trim().isLength({ max: 500 })
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(422).json({ errors: errors.array() });

  const db = getDb();
  const { gp_id, slot_id, reason } = req.body;
  const patientId = req.user.sub;

  const slot = db.prepare('SELECT * FROM availability_slots WHERE id = ? AND gp_id = ? AND is_booked = 0').get(
    parseInt(slot_id), parseInt(gp_id)
  );
  if (!slot) return res.status(409).json({ error: 'Slot not available' });

  const existing = db.prepare('SELECT id FROM appointments WHERE patient_id = ? AND appointment_date = ? AND status = ?').get(
    patientId, slot.slot_date, 'booked'
  );
  if (existing) return res.status(409).json({ error: 'You already have an appointment on this date' });

  const reference = 'GP-' + uuidv4().toUpperCase().slice(0, 8);

  db.prepare('UPDATE availability_slots SET is_booked = 1 WHERE id = ?').run(slot.id);
  const result = db.prepare(
    'INSERT INTO appointments (patient_id, gp_id, slot_id, appointment_date, appointment_time, reason, booking_reference) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(patientId, parseInt(gp_id), slot.id, slot.slot_date, slot.slot_time, reason || null, reference);

  audit(db, patientId, 'book_appointment', `ref=${reference} gp=${gp_id} date=${slot.slot_date}`, req.ip);

  res.status(201).json({ message: 'Appointment booked', booking_reference: reference, id: result.lastInsertRowid });
});

router.get('/my', requireAuth, (req, res) => {
  const db = getDb();
  const rows = db.prepare(`
    SELECT a.id, a.booking_reference, a.appointment_date, a.appointment_time, a.reason, a.status,
           g.full_name as gp_name, g.surgery_name, g.surgery_address, g.phone as surgery_phone
    FROM appointments a
    JOIN gps g ON a.gp_id = g.id
    WHERE a.patient_id = ?
    ORDER BY a.appointment_date DESC, a.appointment_time DESC
  `).all(req.user.sub);
  res.json(rows);
});

router.delete('/:id', requireAuth, [param('id').isInt({ min: 1 })], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const db = getDb();
  const appt = db.prepare('SELECT * FROM appointments WHERE id = ?').get(parseInt(req.params.id));
  if (!appt) return res.status(404).json({ error: 'Appointment not found' });

  if (req.user.role !== 'admin' && appt.patient_id !== req.user.sub) {
    return res.status(403).json({ error: 'Forbidden: not your appointment' });
  }

  const apptDate = new Date(appt.appointment_date + 'T' + appt.appointment_time);
  const hoursUntil = (apptDate - Date.now()) / 3600000;
  if (req.user.role !== 'admin' && hoursUntil < 24) {
    return res.status(400).json({ error: 'Cannot cancel within 24 hours of appointment' });
  }

  db.prepare('UPDATE appointments SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run('cancelled', appt.id);
  db.prepare('UPDATE availability_slots SET is_booked = 0 WHERE id = ?').run(appt.slot_id);

  audit(db, req.user.sub, 'cancel_appointment', `ref=${appt.booking_reference}`, req.ip);
  res.json({ message: 'Appointment cancelled' });
});

router.get('/', requireAuth, requireRole('admin'), (req, res) => {
  const db = getDb();
  const rows = db.prepare(`
    SELECT a.id, a.booking_reference, a.appointment_date, a.appointment_time, a.status,
           u.full_name as patient_name, u.nhs_number,
           g.full_name as gp_name, g.surgery_name
    FROM appointments a
    JOIN users u ON a.patient_id = u.id
    JOIN gps g ON a.gp_id = g.id
    ORDER BY a.appointment_date DESC
  `).all();
  res.json(rows);
});

module.exports = router;
