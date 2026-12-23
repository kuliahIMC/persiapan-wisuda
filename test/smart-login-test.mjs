import { DatabaseSync } from 'node:sqlite';
import worker from '../src/index.js';

console.log('=== MEMULAI TEST SUITE SMART LOGIN ===\n');

// Buka SQLite database lokal
const db = new DatabaseSync('.wrangler/state/v3/d1/miniflare-D1DatabaseObject/b8662b81403f696f52832915d2b7a19bd7ac5c7482fefcf458aec4e76f268efe.sqlite');

// Mock D1 binding menggunakan node:sqlite
const mockD1 = {
  prepare(sql) {
    let boundParams = [];
    return {
      bind(...params) {
        boundParams = params;
        return this;
      },
      async first() {
        const stmt = db.prepare(sql);
        return stmt.get(...boundParams) || null;
      },
      async all() {
        const stmt = db.prepare(sql);
        const results = stmt.all(...boundParams);
        return { results };
      },
      async run() {
        const stmt = db.prepare(sql);
        const result = stmt.run(...boundParams);
        return {
          meta: {
            changes: result.changes,
            last_row_id: Number(result.lastInsertRowid),
          },
        };
      },
    };
  },
};

const mockEnv = {
  WISUDA_DB: mockD1,
  TURNSTILE_SECRET_KEY: 'test-turnstile-secret',
  ASSETS: {
    async fetch(req) {
      return new Response('Mock Asset: ' + new URL(req.url).pathname, { status: 200 });
    },
  },
};

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    console.log(`  ✅ PASS: ${message}`);
    passed++;
  } else {
    console.error(`  ❌ FAIL: ${message}`);
    failed++;
  }
}

// 1. Verifikasi User Asli Tidak Rusak
const originalUser = db.prepare("SELECT * FROM users WHERE username = 'test_user'").get();
assert(originalUser !== undefined && originalUser.id === 1, 'Data user asli "imc studio" utuh dan tidak tersentuh');

// 2. Buat Test User Khusus Pengujian
const testPassword = 'Password123!';
const salt = crypto.getRandomValues(new Uint8Array(16));
const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(testPassword), { name: 'PBKDF2' }, false, ['deriveBits']);
const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
const toB64 = (a) => btoa(String.fromCharCode(...a));
const testHash = `${toB64(salt)}:${toB64(new Uint8Array(bits))}`;

db.prepare("INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (999, 'test_user', ?, 'admin')").run(testHash);

// Mock Turnstile verify
const originalFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const urlStr = String(input);
  if (urlStr.includes('challenges.cloudflare.com')) {
    return new Response(JSON.stringify({ success: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }
  return originalFetch(input, init);
};

// 3. Test Login dengan autoLogout = true (7 hari)
console.log('\n--- Test 1: Login dengan autoLogout = true (7 hari) ---');
const loginReq7Days = new Request('https://wisuda.test/api/login', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Origin': 'https://wisuda.test',
  },
  body: JSON.stringify({
    username: 'test_user',
    password: testPassword,
    turnstileToken: 'test-turnstile-token',
    autoLogout: true,
  }),
});

const loginRes7Days = await worker.fetch(loginReq7Days, mockEnv);
assert(loginRes7Days.status === 200, `Login sukses dengan HTTP 200`);
const loginData7Days = await loginRes7Days.json();
assert(loginData7Days.ok === true, 'Response body ok === true');
assert(loginData7Days.autoLogout === true, 'Response body autoLogout === true');

const cookieHeader7Days = loginRes7Days.headers.get('Set-Cookie');
assert(cookieHeader7Days && cookieHeader7Days.includes('wisuda_session='), 'Set-Cookie memiliki wisuda_session');
assert(cookieHeader7Days && cookieHeader7Days.includes('Max-Age=604800'), 'Set-Cookie memiliki Max-Age=604800 (7 hari)');
assert(cookieHeader7Days && cookieHeader7Days.includes('HttpOnly') && cookieHeader7Days.includes('Secure') && cookieHeader7Days.includes('SameSite=Strict'), 'Cookie flag HttpOnly, Secure, SameSite=Strict aktif');

const token7Days = cookieHeader7Days.match(/wisuda_session=([0-9a-f]+)/)[1];
assert(token7Days.length === 64, 'Token sesi 256-bit (64 karakter hex)');

// Cek di DB
const hashDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token7Days));
const tokenHash7Days = Array.from(new Uint8Array(hashDigest), b => b.toString(16).padStart(2, '0')).join('');
const sessionInDb = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash7Days);
assert(sessionInDb !== undefined, 'Sesi tersimpan di D1 berdasarkan hash token');
assert(sessionInDb.token_hash === tokenHash7Days, 'Hash token cocok di database (token asli tidak disimpan)');
assert(sessionInDb.auto_logout === 1, 'auto_logout di database bernilai 1');
const now = Math.floor(Date.now() / 1000);
assert(sessionInDb.expires_at > now && sessionInDb.expires_at <= now + 604800, 'expires_at di database adalah 7 hari ke depan');

// 4. Test /api/session dengan sesi 7 hari
console.log('\n--- Test 2: Status sesi aktif /api/session ---');
const sessionReq = new Request('https://wisuda.test/api/session', {
  headers: { 'Cookie': `wisuda_session=${token7Days}` },
});
const sessionRes = await worker.fetch(sessionReq, mockEnv);
const sessionData = await sessionRes.json();
assert(sessionRes.status === 200, 'Status endpoint 200');
assert(sessionData.authenticated === true, 'authenticated === true');
assert(sessionData.user.username === 'test_user', 'Username user cocok');
assert(sessionData.autoLogout === true, 'autoLogout cocok');

// 5. Test Login dengan autoLogout = false (Sesi Persisten)
console.log('\n--- Test 3: Login dengan autoLogout = false (Sesi Persisten) ---');
const loginReqPersistent = new Request('https://wisuda.test/api/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'Origin': 'https://wisuda.test' },
  body: JSON.stringify({
    username: 'test_user',
    password: testPassword,
    turnstileToken: 'test-turnstile-token',
    autoLogout: false,
  }),
});
const loginResPersistent = await worker.fetch(loginReqPersistent, mockEnv);
assert(loginResPersistent.status === 200, 'Login persisten sukses 200');
const loginDataPersistent = await loginResPersistent.json();
assert(loginDataPersistent.autoLogout === false, 'autoLogout === false');
assert(loginDataPersistent.expiresAt === null, 'expiresAt === null di response');

const cookieHeaderPersistent = loginResPersistent.headers.get('Set-Cookie');
assert(cookieHeaderPersistent && cookieHeaderPersistent.includes('Max-Age=315360000'), 'Set-Cookie memiliki masa simpan panjang Max-Age=315360000');

const tokenPersistent = cookieHeaderPersistent.match(/wisuda_session=([0-9a-f]+)/)[1];
const hashDigestPersistent = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(tokenPersistent));
const tokenHashPersistent = Array.from(new Uint8Array(hashDigestPersistent), b => b.toString(16).padStart(2, '0')).join('');
const sessionInDbPersistent = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHashPersistent);
assert(sessionInDbPersistent.expires_at === null, 'expires_at di database adalah NULL (tanpa kedaluwarsa otomatis)');
assert(sessionInDbPersistent.auto_logout === 0, 'auto_logout di database bernilai 0');

// 6. Test Penolakan Sesi Kedaluwarsa
console.log('\n--- Test 4: Penolakan Sesi Kedaluwarsa (Expired) ---');
// Buat sesi palsu yang sudah kedaluwarsa 1 jam lalu
const expiredToken = '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff';
const expiredHash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(expiredToken))), b => b.toString(16).padStart(2, '0')).join('');
db.prepare('INSERT INTO sessions (user_id, token_hash, auto_logout, expires_at) VALUES (?, ?, ?, ?)').run(999, expiredHash, 1, now - 3600);

const expiredReq = new Request('https://wisuda.test/api/session', {
  headers: { 'Cookie': `wisuda_session=${expiredToken}` },
});
const expiredRes = await worker.fetch(expiredReq, mockEnv);
const expiredData = await expiredRes.json();
assert(expiredData.authenticated === false, 'Sesi kedaluwarsa ditolak (authenticated: false)');
const expiredCheckInDb = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(expiredHash);
assert(expiredCheckInDb === undefined, 'Sesi kedaluwarsa otomatis dibersihkan dari D1');

// 7. Test Logout (Pencabutan Sesi di Server)
console.log('\n--- Test 5: Logout & Pencabutan Sesi di Server ---');
const logoutReq = new Request('https://wisuda.test/api/logout', {
  method: 'POST',
  headers: {
    'Origin': 'https://wisuda.test',
    'Cookie': `wisuda_session=${token7Days}`,
  },
});
const logoutRes = await worker.fetch(logoutReq, mockEnv);
assert(logoutRes.status === 200, 'Logout mengembalikan status 200');
const logoutCookie = logoutRes.headers.get('Set-Cookie');
assert(logoutCookie && logoutCookie.includes('Max-Age=0'), 'Set-Cookie membersihkan cookie (Max-Age=0)');

// Cek apakah sesi sudah dihapus dari D1
const sessionAfterLogout = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash7Days);
assert(sessionAfterLogout === undefined, 'Sesi telah dihapus dari D1 saat logout');

// Coba akses kembali dengan token yang sudah di-logout
const postLogoutReq = new Request('https://wisuda.test/api/session', {
  headers: { 'Cookie': `wisuda_session=${token7Days}` },
});
const postLogoutRes = await worker.fetch(postLogoutReq, mockEnv);
const postLogoutData = await postLogoutRes.json();
assert(postLogoutData.authenticated === false, 'Token yang sudah logout ditolak (authenticated: false)');

// 8. Test Routing & Redirect Halaman
console.log('\n--- Test 6: Perilaku Redirect Halaman ---');
// A. Akses / tanpa login -> redirect ke /login.html
const rootUnauth = await worker.fetch(new Request('https://wisuda.test/'), mockEnv);
assert(rootUnauth.status === 302 && rootUnauth.headers.get('Location') === '/login.html', '/ tanpa login -> 302 ke /login.html');

// B. Akses / dengan login persisten -> redirect ke /dashboard.html
const rootAuth = await worker.fetch(new Request('https://wisuda.test/', {
  headers: { 'Cookie': `wisuda_session=${tokenPersistent}` },
}), mockEnv);
assert(rootAuth.status === 302 && rootAuth.headers.get('Location') === '/dashboard.html', '/ dengan login -> 302 ke /dashboard.html');

// C. Akses /login.html tanpa login -> buka login.html (200)
const loginPageUnauth = await worker.fetch(new Request('https://wisuda.test/login.html'), mockEnv);
assert(loginPageUnauth.status === 200, '/login.html tanpa login -> 200 menampilkan halaman');

// D. Akses /login.html dengan login -> redirect ke /dashboard.html
const loginPageAuth = await worker.fetch(new Request('https://wisuda.test/login.html', {
  headers: { 'Cookie': `wisuda_session=${tokenPersistent}` },
}), mockEnv);
assert(loginPageAuth.status === 302 && loginPageAuth.headers.get('Location') === '/dashboard.html', '/login.html dengan login -> 302 ke /dashboard.html');

// E. Akses /dashboard.html tanpa login -> redirect ke /login.html
const dashboardUnauth = await worker.fetch(new Request('https://wisuda.test/dashboard.html'), mockEnv);
assert(dashboardUnauth.status === 302 && dashboardUnauth.headers.get('Location') === '/login.html', '/dashboard.html tanpa login -> 302 ke /login.html');

// F. Akses /dashboard.html dengan login -> buka dashboard (200)
const dashboardAuth = await worker.fetch(new Request('https://wisuda.test/dashboard.html', {
  headers: { 'Cookie': `wisuda_session=${tokenPersistent}` },
}), mockEnv);
assert(dashboardAuth.status === 200, '/dashboard.html dengan login -> 200 menampilkan dashboard');

// 9. Test Proteksi API Inventory
console.log('\n--- Test 7: Proteksi API Data Inventaris ---');
const itemsUnauth = await worker.fetch(new Request('https://wisuda.test/api/items'), mockEnv);
assert(itemsUnauth.status === 401, 'GET /api/items tanpa login -> 401 Unauthorized');

const itemsAuth = await worker.fetch(new Request('https://wisuda.test/api/items', {
  headers: { 'Cookie': `wisuda_session=${tokenPersistent}` },
}), mockEnv);
assert(itemsAuth.status === 200, 'GET /api/items dengan login -> 200 OK');
const itemsList = await itemsAuth.json();
assert(Array.isArray(itemsList) && itemsList.length === 17, `Data inventaris aman dan utuh (${itemsList.length} items)`);

// Bersihkan test user & session
db.prepare('DELETE FROM sessions WHERE user_id = 999').run();
db.prepare('DELETE FROM users WHERE id = 999').run();

console.log('\n=======================================');
console.log(`TOTAL TEST: ${passed + failed}`);
console.log(`PASSED    : ${passed}`);
console.log(`FAILED    : ${failed}`);
console.log('=======================================');

if (failed > 0) {
  process.exit(1);
}
