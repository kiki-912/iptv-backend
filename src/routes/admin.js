const express = require("express");
const pool = require("../db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const adminAuth = require("../middleware/adminAuth");

const router = express.Router();

// Ping
router.get("/ping", (req, res) => {
  res.json({
    ok: true,
    section: "admin",
    message: "Admin route working"
  });
});

// Login admin
router.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        ok: false,
        message: "Faltan username o password"
      });
    }

    const result = await pool.query(
      `SELECT * FROM admins WHERE username = $1`,
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        ok: false,
        message: "Credenciales inválidas"
      });
    }

    const admin = result.rows[0];

    const validPassword = await bcrypt.compare(password, admin.password_hash);

    if (!validPassword) {
      return res.status(401).json({
        ok: false,
        message: "Credenciales inválidas"
      });
    }

    const token = jwt.sign(
      {
        admin_id: admin.id,
        username: admin.username,
        role: "admin"
      },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      ok: true,
      message: "Login correcto",
      token,
      admin: {
        id: admin.id,
        username: admin.username
      }
    });

  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error en login admin",
      error: error.message
    });
  }
});

// Listar tokens
router.get("/tokens", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM tokens ORDER BY created_at DESC`
    );

    res.json({
      ok: true,
      tokens: result.rows
    });
  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error listando tokens",
      error: error.message
    });
  }
});

// Crear token
router.post("/tokens", adminAuth, async (req, res) => {
  try {
    const { name, days, max_devices } = req.body;

    if (!name || !days || !max_devices) {
      return res.status(400).json({
        ok: false,
        message: "Faltan datos (name, days, max_devices)"
      });
    }

    const token = Math.random().toString(36).substring(2, 12).toUpperCase();

    const expires_at = new Date();
    expires_at.setDate(expires_at.getDate() + Number(days));

    const result = await pool.query(
      `INSERT INTO tokens (token, name, max_devices, expires_at)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [token, name, max_devices, expires_at]
    );

    res.json({
      ok: true,
      token: result.rows[0]
    });

  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error creando token",
      error: error.message
    });
  }
});

// Cambiar estado de un token
router.patch("/tokens/:id/status", adminAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    if (!status || !["active", "blocked"].includes(status)) {
      return res.status(400).json({
        ok: false,
        message: "Status inválido. Usá 'active' o 'blocked'"
      });
    }

    const result = await pool.query(
      `UPDATE tokens
       SET status = $1, updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [status, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    res.json({
      ok: true,
      token: result.rows[0]
    });
  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error actualizando estado",
      error: error.message
    });
  }
});

// Renovar un token sumando días
// Renovar un token (minutos, horas o días)
router.post("/tokens/:id/renew", async (req, res) => {
  try {
    const { id } = req.params;
    const { minutes, hours, days } = req.body;

    if (!minutes && !hours && !days) {
      return res.status(400).json({
        ok: false,
        message: "Debés enviar minutes, hours o days"
      });
    }

    const tokenResult = await pool.query(
      `SELECT * FROM tokens WHERE id = $1`,
      [id]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    const currentToken = tokenResult.rows[0];
    const currentExpiry = new Date(currentToken.expires_at);
    const now = new Date();

    const baseDate = currentExpiry > now ? currentExpiry : now;

    if (minutes) {
      baseDate.setMinutes(baseDate.getMinutes() + Number(minutes));
    }

    if (hours) {
      baseDate.setHours(baseDate.getHours() + Number(hours));
    }

    if (days) {
      baseDate.setDate(baseDate.getDate() + Number(days));
    }

    const result = await pool.query(
      `UPDATE tokens
       SET expires_at = $1, updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [baseDate, id]
    );

    res.json({
      ok: true,
      token: result.rows[0]
    });

  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error renovando token",
      error: error.message
    });
  }
});

// Ver dispositivos de un token
router.get("/tokens/:id/devices", adminAuth, async (req, res) => {
  try {
    const { id } = req.params;

    const tokenResult = await pool.query(
      `SELECT * FROM tokens WHERE id = $1`,
      [id]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    const devicesResult = await pool.query(
      `SELECT * FROM devices
       WHERE token_id = $1
       ORDER BY first_seen_at ASC`,
      [id]
    );

    res.json({
      ok: true,
      token: tokenResult.rows[0],
      devices: devicesResult.rows
    });
  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error obteniendo dispositivos",
      error: error.message
    });
  }
});

// Resetear dispositivos de un token
router.post("/tokens/:id/reset-devices", adminAuth, async (req, res) => {
  try {
    const { id } = req.params;

    const tokenResult = await pool.query(
      `SELECT * FROM tokens WHERE id = $1`,
      [id]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    await pool.query(
      `DELETE FROM devices WHERE token_id = $1`,
      [id]
    );

    res.json({
      ok: true,
      message: "Dispositivos reseteados correctamente"
    });
  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error reseteando dispositivos",
      error: error.message
    });
  }
});

module.exports = router;