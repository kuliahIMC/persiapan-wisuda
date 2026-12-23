function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    if (key === name) return part.slice(index + 1).trim();
  }
  return null;
}

// 256-bit (32 bytes) cryptographically secure random session token
function generateSessionToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// SHA-256 hash of token to store in database (never store plain tokens)
async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

// Cookie setting: 7 days (604800s) or persistent long-lived (315360000s)
function sessionCookie(token, autoLogout = true) {
  const maxAge = autoLogout ? 604800 : 315360000;
  return [
    `wisuda_session=${token}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    `Max-Age=${maxAge}`,
  ].join("; ");
}

function clearSessionCookie() {
  return [
    "wisuda_session=",
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Max-Age=0",
  ].join("; ");
}

// === VERIFIKASI SESI D1 ===
async function getSession(request, env) {
  const token = getCookie(request, "wisuda_session");
  if (
    !token ||
    typeof token !== "string" ||
    token.length !== 64 ||
    !/^[0-9a-f]{64}$/i.test(token)
  ) {
    return null;
  }

  const tokenHash = await hashToken(token);
  const session = await env.WISUDA_DB.prepare(
    `SELECT s.id, s.user_id, s.auto_logout, s.expires_at, u.username, u.role
     FROM sessions s
     JOIN users u ON s.user_id = u.id
     WHERE s.token_hash = ?`,
  )
    .bind(tokenHash)
    .first();

  if (!session) return null;

  // Cek apakah sesi memiliki batas kedaluwarsa (auto_logout = 1)
  if (session.expires_at !== null && session.expires_at !== undefined) {
    const now = Math.floor(Date.now() / 1000);
    if (session.expires_at <= now) {
      // Sesi sudah kedaluwarsa, hapus dari database
      try {
        await env.WISUDA_DB.prepare("DELETE FROM sessions WHERE id = ?")
          .bind(session.id)
          .run();
      } catch (_) {}
      return null;
    }
  }

  return session;
}

// === VERIFIKASI PASSWORD HASH PBKDF2 ===
async function verifyPassword(password, stored) {
  try {
    const [saltB64, hashB64] = stored.split(":");
    if (!saltB64 || !hashB64) return false;
    const salt = Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"],
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
      key,
      256,
    );
    const hashCheck = btoa(String.fromCharCode(...new Uint8Array(bits)));
    return hashCheck === hashB64;
  } catch {
    return false;
  }
}

function sameOrigin(request, url) {
  const origin = request.headers.get("Origin");
  return !origin || origin === url.origin;
}

function redirect(path) {
  return new Response(null, {
    status: 302,
    headers: { Location: path, "Cache-Control": "no-store" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const json = (data, status = 200, headers = {}) =>
      jsonResponse(data, status, headers);

    // Pastikan database dan secret Turnstile tersedia
    if (!env.WISUDA_DB || !env.TURNSTILE_SECRET_KEY) {
      if (path.startsWith("/api/")) {
        return json({ error: "Konfigurasi autentikasi belum lengkap." }, 503);
      }
      return new Response("Konfigurasi autentikasi belum lengkap.", {
        status: 503,
      });
    }

    if (
      path.startsWith("/api/") &&
      ["POST", "PUT", "PATCH", "DELETE"].includes(method) &&
      !sameOrigin(request, url)
    ) {
      return json({ error: "Origin tidak diizinkan." }, 403);
    }

    // LOGIN
    if (path === "/api/login" && method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Format JSON tidak valid." }, 400);
      }
      if (
        typeof body.username !== "string" ||
        typeof body.password !== "string"
      ) {
        return json({ error: "Username dan password wajib diisi." }, 400);
      }

      // Verifikasi Cloudflare Turnstile - FAIL CLOSED
      const turnstileToken =
        typeof body.turnstileToken === "string" ? body.turnstileToken : "";
      if (!turnstileToken) {
        return json({ error: "Verifikasi manusia gagal." }, 403);
      }

      const verifyForm = new FormData();
      verifyForm.append("secret", env.TURNSTILE_SECRET_KEY);
      verifyForm.append("response", turnstileToken);
      const connectingIp = request.headers.get("CF-Connecting-IP");
      if (connectingIp) verifyForm.append("remoteip", connectingIp);

      try {
        const verifyRes = await fetch(
          "https://challenges.cloudflare.com/turnstile/v0/siteverify",
          { method: "POST", body: verifyForm },
        );
        const verifyData = await verifyRes.json();
        if (!verifyData.success) {
          return json({ error: "Verifikasi manusia gagal." }, 403);
        }
      } catch {
        return json(
          { error: "Gagal memverifikasi Turnstile. Coba lagi." },
          503,
        );
      }

      // CEK USER DARI D1
      const user = await env.WISUDA_DB.prepare(
        "SELECT * FROM users WHERE username = ?",
      )
        .bind(body.username)
        .first();
      if (!user) return json({ error: "Username atau password salah." }, 401);

      const valid = await verifyPassword(body.password, user.password_hash);
      if (!valid) return json({ error: "Username atau password salah." }, 401);

      // SMART LOGIN: Opsi autoLogout (default: true jika dicentang atau tidak didefinisikan)
      const autoLogout = body.autoLogout !== false;
      const now = Math.floor(Date.now() / 1000);
      const expiresAt = autoLogout ? now + 7 * 24 * 60 * 60 : null; // 7 hari atau null (persisten)

      const token = generateSessionToken();
      const tokenHash = await hashToken(token);

      await env.WISUDA_DB.prepare(
        "INSERT INTO sessions (user_id, token_hash, auto_logout, expires_at) VALUES (?, ?, ?, ?)",
      )
        .bind(user.id, tokenHash, autoLogout ? 1 : 0, expiresAt)
        .run();

      return json(
        { ok: true, expiresAt, autoLogout },
        200,
        { "Set-Cookie": sessionCookie(token, autoLogout) },
      );
    }

    // LOGOUT
    if (path === "/api/logout" && method === "POST") {
      const token = getCookie(request, "wisuda_session");
      if (
        token &&
        typeof token === "string" &&
        token.length === 64 &&
        !token.includes(" ")
      ) {
        try {
          const tokenHash = await hashToken(token);
          await env.WISUDA_DB.prepare(
            "DELETE FROM sessions WHERE token_hash = ?",
          )
            .bind(tokenHash)
            .run();
        } catch (err) {
          console.error("Gagal menghapus sesi saat logout:", err);
        }
      }
      return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
    }

    // STATUS LOGIN
    if (path === "/api/session" && method === "GET") {
      const session = await getSession(request, env);
      if (!session) {
        return json(
          { authenticated: false },
          200,
          { "Set-Cookie": clearSessionCookie() },
        );
      }
      return json({
        authenticated: true,
        user: {
          id: session.user_id,
          username: session.username,
          role: session.role,
        },
        autoLogout: session.auto_logout === 1,
        expiresAt: session.expires_at,
      });
    }

    // === API SETUP USER ===
    if (path === "/api/users") {
      const session = await getSession(request, env);
      if (!session) return json({ error: "Silakan login dulu" }, 401);

      if (method === "GET") {
        const { results } = await env.WISUDA_DB.prepare(
          "SELECT id, username, role, created_at FROM users ORDER BY id",
        ).all();
        return json(results || []);
      }

      if (method === "POST") {
        let body;
        try {
          body = await request.json();
        } catch {
          return json({ error: "JSON invalid" }, 400);
        }
        const username = (body.username || "").trim();
        const password = body.password || "";
        const role = body.role || "admin";
        if (!username || !password) {
          return json({ error: "Username & password wajib" }, 400);
        }
        if (username.length > 50 || password.length > 100) {
          return json({ error: "Kepanjangan" }, 400);
        }

        // Hash password
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const key = await crypto.subtle.importKey(
          "raw",
          new TextEncoder().encode(password),
          { name: "PBKDF2" },
          false,
          ["deriveBits"],
        );
        const bits = await crypto.subtle.deriveBits(
          { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
          key,
          256,
        );
        const toB64 = (a) => btoa(String.fromCharCode(...a));
        const hash = `${toB64(salt)}:${toB64(new Uint8Array(bits))}`;

        try {
          const res = await env.WISUDA_DB.prepare(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
          )
            .bind(username, hash, role)
            .run();
          return json({ ok: true, id: res.meta.last_row_id, username }, 201);
        } catch (e) {
          if (String(e).includes("UNIQUE")) {
            return json({ error: "Username sudah ada" }, 409);
          }
          return json({ error: "Gagal: " + e.message }, 500);
        }
      }
    }

    // PROTEKSI SEMUA API LAINNYA
    if (path.startsWith("/api/")) {
      const session = await getSession(request, env);
      if (!session) {
        return json({ error: "Silakan login terlebih dahulu." }, 401);
      }

      try {
        if (path === "/api/items" && method === "GET") {
          const { results } = await env.WISUDA_DB.prepare(
            "SELECT * FROM items ORDER BY kategori, id",
          ).all();
          return json(results || []);
        }
        if (path === "/api/check" && method === "POST") {
          let body;
          try {
            body = await request.json();
          } catch {
            return json({ error: "Format JSON tidak valid." }, 400);
          }
          if (
            !Number.isInteger(Number(body.id)) ||
            typeof body.checked !== "boolean"
          ) {
            return json(
              { error: "ID atau status checklist tidak valid." },
              400,
            );
          }
          const result = await env.WISUDA_DB.prepare(
            "UPDATE items SET checked = ? WHERE id = ?",
          )
            .bind(body.checked ? 1 : 0, Number(body.id))
            .run();
          if (result.meta?.changes === 0) {
            return json({ error: "Barang tidak ditemukan." }, 404);
          }
          return json({ ok: true });
        }
        if (path === "/api/items" && method === "POST") {
          let body;
          try {
            body = await request.json();
          } catch {
            return json({ error: "Format JSON tidak valid." }, 400);
          }
          const nama = typeof body.nama === "string" ? body.nama.trim() : "";
          const kategori = body.kategori;
          const jumlah =
            typeof body.jumlah === "string" ? body.jumlah.trim() : "";
          const kategoriValid = [
            "core",
            "video",
            "audio",
            "network",
            "power",
            "support",
          ];
          if (!nama || nama.length > 150) {
            return json(
              { error: "Nama barang wajib diisi (maks. 150 karakter)." },
              400,
            );
          }
          if (!kategoriValid.includes(kategori)) {
            return json({ error: "Kategori tidak valid." }, 400);
          }
          if (!jumlah || jumlah.length > 50) {
            return json(
              { error: "Jumlah wajib diisi (maks. 50 karakter)." },
              400,
            );
          }
          const result = await env.WISUDA_DB.prepare(
            "INSERT OR IGNORE INTO items (nama, kategori, jumlah, status, checked) VALUES (?, ?, ?, ?, ?)",
          )
            .bind(nama, kategori, jumlah, "Tambahan", 0)
            .run();
          if (result.meta.changes === 0) {
            return json({ error: "Barang dengan nama itu sudah ada" }, 409);
          }
          return json({ ok: true, id: result.meta?.last_row_id }, 201);
        }
        const deleteMatch = path.match(/^\/api\/items\/(\d+)$/);
        if (deleteMatch && method === "DELETE") {
          const id = Number(deleteMatch[1]);
          const result = await env.WISUDA_DB.prepare(
            "DELETE FROM items WHERE id = ?",
          )
            .bind(id)
            .run();
          if (result.meta?.changes === 0) {
            return json({ error: "Barang tidak ditemukan." }, 404);
          }
          return json({ ok: true });
        }
        return json({ error: "Endpoint tidak ditemukan." }, 404);
      } catch (error) {
        console.error("API error:", error);
        return json({ error: "Terjadi kesalahan pada server." }, 500);
      }
    }

    if (method !== "GET" && method !== "HEAD") {
      return new Response("Method tidak diizinkan.", { status: 405 });
    }
    if (!env.ASSETS) {
      return new Response("Binding ASSETS belum dikonfigurasi.", {
        status: 503,
      });
    }

    // === ROUTING HALAMAN DENGAN VALIDASI SESI ===
    if (path === "/") {
      const session = await getSession(request, env);
      return redirect(session ? "/dashboard.html" : "/login.html");
    }

    if (path === "/login.html") {
      const session = await getSession(request, env);
      if (session) {
        return redirect("/dashboard.html");
      }
      return env.ASSETS.fetch(request);
    }

    if (path === "/dashboard.html") {
      const session = await getSession(request, env);
      if (!session) {
        return redirect("/login.html");
      }
      return env.ASSETS.fetch(request);
    }

    return env.ASSETS.fetch(request);
  },
};
