import { Request, Response } from 'express';
import { validationResult } from 'express-validator';
import prisma from '../lib/prisma';
import { success, error, validationError } from '../utils/response';
import logger from '../utils/logger';
import config from '../config';
import { createAuditLog, AuditActions } from '../utils/auditLog';

export async function updateUserRole(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const { id } = req.params;
  const { role } = req.body;

  try {
    const user = await prisma.user.findUnique({ where: { id } });

    if (!user) {
      return error(res, 'User not found', 404);
    }

    const updatedUser = await prisma.user.update({
      where: { id },
      data: { role },
      select: {
        id: true,
        username: true,
        email: true,
        role: true,
        createdAt: true,
      },
    });

    await createAuditLog(req.user!.id, AuditActions.ROLE_CHANGE, `Changed user ${id} role to ${role}`, req);

    return success(res, updatedUser, 'User role updated successfully');
  } catch (err) {
    logger.error('Update user role error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function listUsers(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const page = parseInt(req.query.page as string) || config.pagination.defaultPage;
  const limit = Math.min(parseInt(req.query.limit as string) || config.pagination.defaultLimit, config.pagination.maxLimit);
  const role = req.query.role as string;
  const keyword = req.query.keyword as string;

  const skip = (page - 1) * limit;

  try {
    const where: any = {};

    if (role) {
      where.role = role;
    }

    if (keyword) {
      where.OR = [{ username: { contains: keyword } }, { email: { contains: keyword } }];
    }

    const [users, total] = await Promise.all([
      prisma.user.findMany({
        where,
        select: {
          id: true,
          username: true,
          email: true,
          role: true,
          emailVerified: true,
          createdAt: true,
        },
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
      }),
      prisma.user.count({ where }),
    ]);

    return success(
      res,
      {
        users,
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.ceil(total / limit),
        },
      },
      'Users retrieved successfully',
    );
  } catch (err) {
    logger.error('List users error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function revokeUserTokens(req: Request, res: Response) {
  const { id } = req.params;

  try {
    const user = await prisma.user.findUnique({ where: { id } });

    if (!user) {
      return error(res, 'User not found', 404);
    }

    await prisma.refreshToken.updateMany({
      where: { userId: id, revoked: false },
      data: { revoked: true },
    });

    await createAuditLog(req.user!.id, AuditActions.TOKEN_REVOKED, `Revoked all tokens for user ${id}`, req);

    return success(res, null, 'User tokens revoked successfully');
  } catch (err) {
    logger.error('Revoke user tokens error:', err);
    return error(res, 'Internal server error', 500);
  }
}
