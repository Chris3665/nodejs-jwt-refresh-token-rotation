import * as authService from '../services/auth.service.js';

export const register = async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email y contraseña requeridos' });
    }

    const user = await authService.register(email, password);
    return res.status(201).json({ message: 'Usuario creado', user });
  } catch (error) {
    return res
      .status(error.statusCode || 500)
      .json({ error: error.message || 'Error al registrar usuario' });
  }
};

export const login = async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email y contraseña requeridos' });
    }

    const tokens = await authService.login(email, password);
    return res.status(200).json(tokens);
  } catch (error) {
    return res
      .status(error.statusCode || 500)
      .json({ error: error.message || 'Error al iniciar sesión' });
  }
};

export const refresh = async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh Token requerido' });
    }

    const tokens = await authService.rotateRefreshToken(refreshToken);
    return res.status(200).json(tokens);
  } catch (error) {
    return res
      .status(error.statusCode || 500)
      .json({ error: error.message || 'Error al refrescar token' });
  }
};

export const logout = async (req, res) => {
  try {
    await authService.logoutAll(req.user.sub);
    return res
      .status(200)
      .json({ message: 'Todas las sesiones fueron revocadas correctamente' });
  } catch {
    return res.status(500).json({ error: 'Error al cerrar sesión' });
  }
};

export const profile = (req, res) => {
  return res.status(200).json({
    message: 'Acceso autorizado',
    user: req.user,
  });
};