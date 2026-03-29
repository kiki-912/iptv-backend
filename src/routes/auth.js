const express = require("express");
const pool = require("../db");

const router = express.Router();

router.get("/ping", (req, res) => {
  res.json({
    ok: true,
    section: "auth",
    message: "Auth route working"
  });
});

router.post("/token-login", async (req, res) => {
  try {
    const { token, device_id, device_name, platform } = req.body;

    if (!token || !device_id) {
      return res.status(400).json({
        ok: false,
        message: "Faltan datos: token y device_id son obligatorios"
      });
    }

    const tokenResult = await pool.query(
      `SELECT * FROM tokens WHERE token = $1`,
      [token]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    const account = tokenResult.rows[0];

    if (account.status !== "active") {
      return res.status(403).json({
        ok: false,
        message: "Token bloqueado o inactivo"
      });
    }

    const now = new Date();
    const expiresAt = new Date(account.expires_at);

    if (expiresAt < now) {
      return res.status(403).json({
        ok: false,
        message: "Token vencido"
      });
    }

    const existingDeviceResult = await pool.query(
      `SELECT * FROM devices WHERE token_id = $1 AND device_id = $2`,
      [account.id, device_id]
    );

    if (existingDeviceResult.rows.length > 0) {
      await pool.query(
        `UPDATE devices
         SET last_seen_at = NOW(),
             device_name = $1,
             platform = $2,
             is_active = TRUE
         WHERE token_id = $3 AND device_id = $4`,
        [device_name || null, platform || null, account.id, device_id]
      );
    } else {
      const activeDevicesResult = await pool.query(
        `SELECT COUNT(*)::int AS count
         FROM devices
         WHERE token_id = $1 AND is_active = TRUE`,
        [account.id]
      );

      const activeDevicesCount = activeDevicesResult.rows[0].count;

      if (activeDevicesCount >= account.max_devices) {
        return res.status(403).json({
          ok: false,
          message: "Límite de dispositivos alcanzado",
          max_devices: account.max_devices
        });
      }

      await pool.query(
        `INSERT INTO devices (token_id, device_id, device_name, platform)
         VALUES ($1, $2, $3, $4)`,
        [account.id, device_id, device_name || null, platform || null]
      );
    }

    const usedDevicesResult = await pool.query(
      `SELECT COUNT(*)::int AS count
       FROM devices
       WHERE token_id = $1 AND is_active = TRUE`,
      [account.id]
    );

    const used_devices = usedDevicesResult.rows[0].count;
    const msLeft = expiresAt.getTime() - now.getTime();
    const days_left = Math.max(0, Math.ceil(msLeft / (1000 * 60 * 60 * 24)));

    res.json({
      ok: true,
      message: "Acceso permitido",
      account: {
        id: account.id,
        token: account.token,
        name: account.name,
        status: account.status,
        max_devices: account.max_devices,
        used_devices,
        expires_at: account.expires_at,
        days_left
      }
    });

  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error validando token",
      error: error.message
    });
  }
});

// NUEVO: estado de sesión sin registrar ni reloguear
router.post("/status", async (req, res) => {
  try {
    const { token, device_id } = req.body;

    if (!token || !device_id) {
      return res.status(400).json({
        ok: false,
        message: "Faltan token o device_id"
      });
    }

    const tokenResult = await pool.query(
      `SELECT * FROM tokens WHERE token = $1`,
      [token]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "Token no encontrado"
      });
    }

    const account = tokenResult.rows[0];

    if (account.status !== "active") {
      return res.status(403).json({
        ok: false,
        message: "Token bloqueado o inactivo"
      });
    }

    const now = new Date();
    const expiresAt = new Date(account.expires_at);

    if (expiresAt < now) {
      return res.status(403).json({
        ok: false,
        message: "Token vencido"
      });
    }

    const existingDeviceResult = await pool.query(
      `SELECT * FROM devices WHERE token_id = $1 AND device_id = $2 AND is_active = TRUE`,
      [account.id, device_id]
    );

    if (existingDeviceResult.rows.length === 0) {
      return res.status(403).json({
        ok: false,
        message: "Dispositivo no autorizado"
      });
    }

    await pool.query(
      `UPDATE devices
       SET last_seen_at = NOW()
       WHERE token_id = $1 AND device_id = $2`,
      [account.id, device_id]
    );

    const usedDevicesResult = await pool.query(
      `SELECT COUNT(*)::int AS count
       FROM devices
       WHERE token_id = $1 AND is_active = TRUE`,
      [account.id]
    );

    const used_devices = usedDevicesResult.rows[0].count;
    const msLeft = expiresAt.getTime() - now.getTime();
    const days_left = Math.max(0, Math.ceil(msLeft / (1000 * 60 * 60 * 24)));

    res.json({
      ok: true,
      account: {
        id: account.id,
        token: account.token,
        name: account.name,
        status: account.status,
        max_devices: account.max_devices,
        used_devices,
        expires_at: account.expires_at,
        days_left
      }
    });

  } catch (error) {
    res.status(500).json({
      ok: false,
      message: "Error verificando estado",
      error: error.message
    });
  }
});

module.exports = router;