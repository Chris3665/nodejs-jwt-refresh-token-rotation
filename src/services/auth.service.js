import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import { pool } from '../config/db.js';

const REFRESH_TTL_DAYS = 7;
const SALT_ROUNDS = 10;

const createHttpError = (message, statusCode) => {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
};

const hashToken = (token) =>
  crypto.createHash('sha256').update(token).digest('hex');

const generateAccessToken = (user) =>
  jwt.sign(
    { sub: user.id, email: user.email },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: '15m' }
  );

const generateRefreshToken = () => {
  const plainToken = crypto.randomBytes(64).toString('hex');
  const tokenHash = hashToken(plainToken);
  const expiresAt = new Date(
    Date.now() + REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000
  );

  return { plainToken, tokenHash, expiresAt };
};

export const register = async (email, password) => {
  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

  try {
    const { rows } = await pool.query(
      `INSERT INTO users (email, password_hash)
       VALUES ($1, $2)
       RETURNING id, email, created_at`,
      [email, passwordHash]
    );

    return rows[0];
  } catch (error) {
    if (error.code === '23505') {
      throw createHttpError('El correo ya está registrado', 409);
    }
    throw error;
  }
};

export const login = async (email, password) => {
  const { rows } = await pool.query(
    'SELECT id, email, password_hash FROM users WHERE email = $1',
    [email]
  );

  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    throw createHttpError('Credenciales inválidas', 401);
  }

  const accessToken = generateAccessToken(user);
  const { plainToken, tokenHash, expiresAt } = generateRefreshToken();

  await pool.query(
    `INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
     VALUES ($1, $2, $3)`,
    [user.id, tokenHash, expiresAt]
  );

  return { accessToken, refreshToken: plainToken };
};

export const rotateRefreshToken = async (incomingToken) => {
  const client = await pool.connect();
  let committed = false;

  try {
    await client.query('BEGIN');

    const incomingHash = hashToken(incomingToken);
    const { rows } = await client.query(
      `SELECT rt.*, u.email
       FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1
       FOR UPDATE`,
      [incomingHash]
    );

    const storedToken = rows[0];
    if (!storedToken) {
      throw createHttpError('Refresh Token no válido', 401);
    }

    // Si el token ya había sido rotado o revocado, se revocan todas las sesiones del usuario
    if (storedToken.is_revoked) {
      await client.query(
        'UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1',
        [storedToken.user_id]
      );
      await client.query('COMMIT');
      committed = true;
      throw createHttpError(
        'Intento de reutilización detectado. Todas las sesiones fueron revocadas.',
        401
      );
    }

    if (new Date(storedToken.expires_at) < new Date()) {
      await client.query(
        'UPDATE refresh_tokens SET is_revoked = TRUE WHERE id = $1',
        [storedToken.id]
      );
      await client.query('COMMIT');
      committed = true;
      throw createHttpError('Refresh Token expirado', 401);
    }

    // Emisión del nuevo par de tokens
    const newAccessToken = generateAccessToken({
      id: storedToken.user_id,
      email: storedToken.email,
    });
    const { plainToken, tokenHash, expiresAt } = generateRefreshToken();

    // Invalidar el token anterior y enlazarlo con el nuevo (rotación)
    await client.query(
      `UPDATE refresh_tokens
       SET is_revoked = TRUE, replaced_by = $1
       WHERE id = $2`,
      [tokenHash, storedToken.id]
    );

    // Guardar el nuevo Refresh Token activo
    await client.query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [storedToken.user_id, tokenHash, expiresAt]
    );

    await client.query('COMMIT');
    committed = true;

    return { accessToken: newAccessToken, refreshToken: plainToken };
  } catch (error) {
    if (!committed) {
      await client.query('ROLLBACK');
    }
    throw error;
  } finally {
    client.release();
  }
};

export const logoutAll = async (userId) => {
  await pool.query(
    `UPDATE refresh_tokens
     SET is_revoked = TRUE
     WHERE user_id = $1 AND is_revoked = FALSE`,
    [userId]
  );
};