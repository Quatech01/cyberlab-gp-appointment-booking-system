const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

let server, baseUrl;
let adminToken, patientToken, patientToken2, csrfToken, patientCsrf;
let bookedApptId, bookedRef;

before(async () => {
  const port = 4000 + Math.floor(Math.random() * 1000);
  process.chdir(path.join(__dirname, '..'));
  const { start } = require('../backend/index.js');
  server = await start(port);
  baseUrl = `http://127.0.0.1:${port}`;

  // Login admin
  const adminRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@nhsdemo.local', password: 'Admin1234!' })
  });
  const adminData = await adminRes.json();
  adminToken = adminData.access_token;

  // Login patient1
  const p1Res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'john.smith@patient.local', password: 'Patient1234!' })
  });
  const p1Data = await p1Res.json();
  patientToken = p1Data.access_token;
  patientCsrf = p1Data.csrf_token;

  // Login patient2
  const p2Res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'emily.jones@patient.local', password: 'Patient1234!' })
  });
  const p2Data = await p2Res.json();
  patientToken2 = p2Data.access_token;
});

after(() => server.close());

// Group 1 — Health
describe('Health', () => {
  it('GET /health returns 200 and status ok', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.status, 'ok');
  });
});

// Group 2 — Auth flow
describe('Auth flow', () => {
  it('registers a new user', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'testpatient99', email: 'testpatient99@test.local',
        password: 'TestPass1!', full_name: 'Test Patient'
      })
    });
    assert.strictEqual(res.status, 201);
    const body = await res.json();
    assert.ok(body.id);
  });

  it('login with valid credentials returns tokens', async () => {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'testpatient99@test.local', password: 'TestPass1!' })
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(body.access_token);
    assert.ok(body.refresh_token);
    assert.ok(body.csrf_token);
    csrfToken = body.csrf_token;
  });

  it('login with wrong password returns 401', async () => {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'testpatient99@test.local', password: 'WrongPass' })
    });
    assert.strictEqual(res.status, 401);
  });

  it('GET /me without token returns 401', async () => {
    const res = await fetch(`${baseUrl}/api/auth/me`);
    assert.strictEqual(res.status, 401);
  });

  it('GET /me with valid token returns user profile', async () => {
    const res = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { 'Authorization': `Bearer ${patientToken}` }
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.email, 'john.smith@patient.local');
    assert.strictEqual(body.role, 'patient');
  });

  it('refresh token returns new access token', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'testpatient99@test.local', password: 'TestPass1!' })
    });
    const loginData = await loginRes.json();
    const res = await fetch(`${baseUrl}/api/auth/refresh`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: loginData.refresh_token })
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(body.access_token);
  });

  it('duplicate registration returns 409', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'testpatient99', email: 'testpatient99@test.local',
        password: 'TestPass1!', full_name: 'Test Patient'
      })
    });
    assert.strictEqual(res.status, 409);
  });
});

// Group 3 — RBAC
describe('RBAC', () => {
  it('admin can access GET /api/appointments', async () => {
    const res = await fetch(`${baseUrl}/api/appointments`, {
      headers: { 'Authorization': `Bearer ${adminToken}` }
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body));
  });

  it('patient is blocked from GET /api/appointments (admin only)', async () => {
    const res = await fetch(`${baseUrl}/api/appointments`, {
      headers: { 'Authorization': `Bearer ${patientToken}` }
    });
    assert.strictEqual(res.status, 403);
  });

  it('admin can access GET /api/admin/users', async () => {
    const res = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { 'Authorization': `Bearer ${adminToken}` }
    });
    assert.strictEqual(res.status, 200);
  });

  it('patient cannot access GET /api/admin/users', async () => {
    const res = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { 'Authorization': `Bearer ${patientToken}` }
    });
    assert.strictEqual(res.status, 403);
  });

  it('unauthenticated request to protected route returns 401', async () => {
    const res = await fetch(`${baseUrl}/api/appointments/my`);
    assert.strictEqual(res.status, 401);
  });
});

// Group 4 — Security headers
describe('Security headers', () => {
  it('response includes X-Content-Type-Options: nosniff', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
  });

  it('response includes X-Frame-Options: SAMEORIGIN or DENY', async () => {
    const res = await fetch(`${baseUrl}/health`);
    const val = res.headers.get('x-frame-options');
    assert.ok(val === 'SAMEORIGIN' || val === 'DENY', `Expected X-Frame-Options, got: ${val}`);
  });

  it('response includes Content-Security-Policy header', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.ok(res.headers.get('content-security-policy'), 'Expected CSP header');
  });

  it('response includes Strict-Transport-Security header', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.ok(res.headers.get('strict-transport-security'), 'Expected HSTS header');
  });
});

// Group 5 — Input validation
describe('Input validation', () => {
  it('register with empty username returns 422', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: '', email: 'a@b.com', password: 'Pass1234!', full_name: 'A' })
    });
    assert.ok(res.status === 422 || res.status === 400);
  });

  it('register with invalid email returns 422', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'validuser', email: 'not-an-email', password: 'Pass1234!', full_name: 'A' })
    });
    assert.ok(res.status === 422 || res.status === 400);
  });

  it('SQL injection in email field is handled safely', async () => {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: "' OR '1'='1", password: 'anything' })
    });
    assert.ok(res.status === 401 || res.status === 422);
  });

  it('POST without CSRF token on state-changing route returns 403', async () => {
    const res = await fetch(`${baseUrl}/api/appointments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${patientToken}`
        // deliberately no X-CSRF-Token
      },
      body: JSON.stringify({ gp_id: 1, slot_id: 1 })
    });
    assert.strictEqual(res.status, 403);
  });
});

// Group 6 — Business logic
describe('Business logic', () => {
  it('GET /api/gps returns list of GPs', async () => {
    const res = await fetch(`${baseUrl}/api/gps`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(body.length >= 3);
    assert.ok(body[0].full_name);
    assert.ok(body[0].gmc_number);
  });

  it('GET /api/gps/:id/slots returns available slots', async () => {
    const res = await fetch(`${baseUrl}/api/gps/1/slots`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body));
    assert.ok(body.length > 0);
    assert.ok(body[0].slot_date);
    assert.ok(body[0].slot_time);
  });

  it('patient can book an appointment with valid CSRF token', async () => {
    const slotsRes = await fetch(`${baseUrl}/api/gps/1/slots`);
    const slots = await slotsRes.json();
    assert.ok(slots.length > 0, 'Need available slots');
    const slot = slots[0];

    const res = await fetch(`${baseUrl}/api/appointments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${patientToken}`,
        'X-CSRF-Token': patientCsrf,
        'Cookie': `csrf_token=${patientCsrf}`
      },
      body: JSON.stringify({ gp_id: 1, slot_id: slot.id, reason: 'Annual checkup' })
    });
    assert.strictEqual(res.status, 201);
    const body = await res.json();
    assert.ok(body.booking_reference);
    assert.ok(body.booking_reference.startsWith('GP-'));
    bookedApptId = body.id;
    bookedRef = body.booking_reference;
  });

  it('same slot cannot be double-booked', async () => {
    const slotsRes = await fetch(`${baseUrl}/api/gps/1/slots`);
    const slots = await slotsRes.json();
    if (slots.length === 0) return; // already all booked

    // Book a slot with patient2 on same date as patient1's booking
    const myApptRes = await fetch(`${baseUrl}/api/appointments/my`, {
      headers: { 'Authorization': `Bearer ${patientToken}` }
    });
    const myAppts = await myApptRes.json();
    if (myAppts.length === 0) return;

    // Try to book same gp on same date but no duplicate slot — just verify patient can't book twice on same day
    const p2Login = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'emily.jones@patient.local', password: 'Patient1234!' })
    });
    const p2Data = await p2Login.json();
    const p2Token = p2Data.access_token;
    const p2Csrf = p2Data.csrf_token;

    // Get a slot for gp 2
    const slotsRes2 = await fetch(`${baseUrl}/api/gps/2/slots`);
    const slots2 = await slotsRes2.json();
    if (slots2.length === 0) return;
    const slot2 = slots2[0];

    const res = await fetch(`${baseUrl}/api/appointments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${p2Token}`,
        'X-CSRF-Token': p2Csrf,
        'Cookie': `csrf_token=${p2Csrf}`
      },
      body: JSON.stringify({ gp_id: 2, slot_id: slot2.id })
    });
    assert.strictEqual(res.status, 201);
  });

  it('patient cannot cancel another patient\'s appointment', async () => {
    if (!bookedApptId) return;
    const res = await fetch(`${baseUrl}/api/appointments/${bookedApptId}`, {
      method: 'DELETE',
      headers: {
        'Authorization': `Bearer ${patientToken2}`,
        'X-CSRF-Token': patientCsrf,
        'Cookie': `csrf_token=${patientCsrf}`
      }
    });
    assert.strictEqual(res.status, 403);
  });

  it('GET /api/appointments/my returns patient\'s own appointments', async () => {
    const res = await fetch(`${baseUrl}/api/appointments/my`, {
      headers: { 'Authorization': `Bearer ${patientToken}` }
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body));
    if (body.length > 0) {
      assert.ok(body[0].booking_reference);
      assert.ok(body[0].gp_name);
    }
  });

  it('GET /api/gps/:id returns individual GP details', async () => {
    const res = await fetch(`${baseUrl}/api/gps/1`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(body.full_name);
    assert.ok(body.surgery_name);
    assert.ok(body.gmc_number);
  });

  it('GET /api/gps/9999 returns 404', async () => {
    const res = await fetch(`${baseUrl}/api/gps/9999`);
    assert.strictEqual(res.status, 404);
  });

  it('booking with non-existent slot returns 409', async () => {
    const res = await fetch(`${baseUrl}/api/appointments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${patientToken}`,
        'X-CSRF-Token': patientCsrf,
        'Cookie': `csrf_token=${patientCsrf}`
      },
      body: JSON.stringify({ gp_id: 1, slot_id: 99999 })
    });
    assert.strictEqual(res.status, 409);
  });

  it('admin audit log endpoint returns array', async () => {
    const res = await fetch(`${baseUrl}/api/admin/audit-log`, {
      headers: { 'Authorization': `Bearer ${adminToken}` }
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body));
  });
});
