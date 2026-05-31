import { Request, Response, NextFunction } from 'express';
import { verifyToken, isTokenBlacklisted } from '../lib/jwt';
import prisma from '../lib/prisma';
import { error } from '../utils/response';
import logger from '../utils/logger';

declare global {
  namespace Express {
    interface Request {
      user?: {
        id: string;
        role: string;
      };
    }
  }
}

export async function authenticate(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return error(res, 'Unauthorized - No token provided', 401);
  }

  const token = authHeader.split(' ')[1];

  try {
    const blacklisted = await isTokenBlacklisted(token);
    if (blacklisted) {
      return error(res, 'Unauthorized - Token has been revoked', 401);
    }

    const decoded = verifyToken(token);
    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      select: { id: true, role: true, lastPasswordChange: true },
    });

    if (!user) {
      return error(res, 'Unauthorized - User not found', 401);
    }

    if (user.lastPasswordChange) {
      const passwordChangeTime = Math.floor(user.lastPasswordChange.getTime() / 1000);
      if (decoded.iat < passwordChangeTime) {
        return error(res, 'Unauthorized - Token expired due to password change', 401);
      }
    }

    req.user = {
      id: user.id,
      role: user.role,
    };

    next();
  } catch (err) {
    logger.warn('Authentication failed:', err);
    return error(res, 'Unauthorized - Invalid token', 401);
  }
}

export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) {
      return error(res, 'Unauthorized', 401);
    }

    if (!roles.includes(req.user.role)) {
      logger.warn(`Forbidden access attempt: user ${req.user.id} with role ${req.user.role} tried to access resource requiring ${roles.join(', ')}`);
      return error(res, 'Forbidden - Insufficient permissions', 403);
    }

    next();
  };
}
