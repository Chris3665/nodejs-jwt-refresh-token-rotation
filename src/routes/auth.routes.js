import { Router } from 'express';
import * as authController from '../controllers/auth.controller.js';
import { authenticateAccessToken } from '../middlewares/auth.middleware.js';

const router = Router();

router.post('/register', authController.register);
router.post('/login', authController.login);
router.post('/refresh', authController.refresh);
router.post('/logout', authenticateAccessToken, authController.logout);
router.get('/profile', authenticateAccessToken, authController.profile);

export default router;