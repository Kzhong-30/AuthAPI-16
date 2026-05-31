import { Request, Response } from 'express';
import { validationResult } from 'express-validator';
import bcrypt from 'bcryptjs';
import prisma from '../lib/prisma';
import { generateAccessToken, generateRefreshToken, verifyToken, getTokenExpiration, isTokenBlacklisted, addToBlacklist } from '../lib/jwt';
import { success, error, validationError } from '../utils/response';
import logger from '../utils/logger';
import config from '../config';
import { createAuditLog, AuditActions } from '../utils/auditLog';

export async function register(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const { username, email, password } = req.body;

  try {
    const existingUser = await prisma.user.findFirst({
      where: {
        OR: [{ email }, { username }],
      },
    });

    if (existingUser) {
      if (existingUser.email === email) {
        return error(res, 'Email already exists', 400);
      }
      return error(res, 'Username already exists', 400);
    }

    const hashedPassword = await bcrypt.hash(password, config.bcrypt.saltRounds);

    const user = await prisma.user.create({
      data: {
        username,
        email,
        password: hashedPassword,
        lastPasswordChange: new Date(),
      },
      select: {
        id: true,
        username: true,
        email: true,
        role: true,
        emailVerified: true,
        createdAt: true,
      },
    });

    await createAuditLog(user.id, AuditActions.REGISTER, 'User registered successfully', req);

    return success(res, user, 'Registration successful');
  } catch (err) {
    logger.error('Registration error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function login(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const { email, password } = req.body;

  try {
    const user = await prisma.user.findUnique({ where: { email } });

    if (!user) {
      return error(res, 'Invalid credentials', 401);
    }

    if (user.lockoutUntil && user.lockoutUntil > new Date()) {
      const remainingMinutes = Math.ceil((user.lockoutUntil.getTime() - Date.now()) / 60000);
      await createAuditLog(user.id, AuditActions.LOGIN_FAILED, `Account locked. Try again in ${remainingMinutes} minutes`, req);
      return error(res, `Account locked. Try again in ${remainingMinutes} minutes`, 423);
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      const newAttempts = user.failedLoginAttempts + 1;
      const shouldLock = newAttempts >= config.loginAttempts.maxAttempts;
      const lockoutUntil = shouldLock ? new Date(Date.now() + config.loginAttempts.lockoutMinutes * 60000) : null;

      await prisma.user.update({
        where: { id: user.id },
        data: {
          failedLoginAttempts: newAttempts,
          lockoutUntil,
        },
      });

      await createAuditLog(user.id, AuditActions.LOGIN_FAILED, `Failed attempt ${newAttempts}/${config.loginAttempts.maxAttempts}`, req);

      if (shouldLock) {
        return error(res, `Account locked for ${config.loginAttempts.lockoutMinutes} minutes`, 423);
      }
      return error(res, 'Invalid credentials', 401);
    }

    await prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: user.id },
        data: {
          failedLoginAttempts: 0,
          lockoutUntil: null,
        },
      });

      await tx.refreshToken.updateMany({
        where: { userId: user.id, revoked: false },
        data: { revoked: true },
      });

      const payload = { userId: user.id, role: user.role };
      const accessToken = generateAccessToken(payload);
      const refreshToken = generateRefreshToken(payload);
      const expiresAt = getTokenExpiration(config.jwt.refreshExpiresIn);

      await tx.refreshToken.create({
        data: {
          token: refreshToken,
          userId: user.id,
          expiresAt,
        },
      });

      await createAuditLog(user.id, AuditActions.LOGIN_SUCCESS, 'Login successful', req);

      return success(
        res,
        {
          accessToken,
          refreshToken,
          user: {
            id: user.id,
            username: user.username,
            email: user.email,
            role: user.role,
            emailVerified: user.emailVerified,
          },
        },
        'Login successful',
      );
    });
  } catch (err) {
    logger.error('Login error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function refreshToken(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const { refreshToken } = req.body;

  try {
    const decoded = verifyToken(refreshToken);

    const storedToken = await prisma.refreshToken.findUnique({
      where: { token: refreshToken },
      include: { user: true },
    });

    if (!storedToken || storedToken.revoked || storedToken.expiresAt < new Date()) {
      return error(res, 'Invalid or expired refresh token', 401);
    }

    await prisma.$transaction(async (tx) => {
      await tx.refreshToken.update({
        where: { id: storedToken.id },
        data: { revoked: true },
      });

      const payload = { userId: storedToken.user.id, role: storedToken.user.role };
      const newAccessToken = generateAccessToken(payload);
      const newRefreshToken = generateRefreshToken(payload);
      const expiresAt = getTokenExpiration(config.jwt.refreshExpiresIn);

      await tx.refreshToken.create({
        data: {
          token: newRefreshToken,
          userId: storedToken.user.id,
          expiresAt,
        },
      });

      await createAuditLog(storedToken.user.id, AuditActions.REFRESH_TOKEN, 'Token refreshed successfully', req);

      return success(res, { accessToken: newAccessToken, refreshToken: newRefreshToken }, 'Token refreshed successfully');
    });
  } catch (err) {
    logger.error('Refresh token error:', err);
    return error(res, 'Invalid refresh token', 401);
  }
}

export async function getCurrentUser(req: Request, res: Response) {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user?.id },
      select: {
        id: true,
        username: true,
        email: true,
        role: true,
        emailVerified: true,
        createdAt: true,
      },
    });

    if (!user) {
      return error(res, 'User not found', 404);
    }

    return success(res, user, 'User retrieved successfully');
  } catch (err) {
    logger.error('Get current user error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function logout(req: Request, res: Response) {
  try {
    const authHeader = req.headers.authorization;
    const token = authHeader?.split(' ')[1];

    await prisma.$transaction(async (tx) => {
      if (token) {
        const decoded = verifyToken(token);
        const expiresAt = new Date(decoded.exp * 1000);

        await tx.blacklistedToken.create({
          data: {
            token,
            userId: req.user!.id,
            expiresAt,
          },
        });

        await tx.refreshToken.updateMany({
          where: {
            userId: req.user?.id,
            revoked: false,
          },
          data: { revoked: true },
        });
      }

      await createAuditLog(req.user!.id, AuditActions.LOGOUT, 'User logged out successfully', req);
    });

    return success(res, null, 'Logged out successfully');
  } catch (err) {
    logger.error('Logout error:', err);
    return error(res, 'Internal server error', 500);
  }
}