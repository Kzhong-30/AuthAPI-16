import crypto from 'crypto';
import { Request, Response } from 'express';
import { validationResult } from 'express-validator';
import bcrypt from 'bcryptjs';
import prisma from '../lib/prisma';
import { success, error, validationError } from '../utils/response';
import logger from '../utils/logger';
import config from '../config';
import { createAuditLog, AuditActions } from '../utils/auditLog';

export async function requestEmailVerification(req: Request, res: Response) {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user?.id },
    });

    if (!user) {
      return error(res, 'User not found', 404);
    }

    if (user.emailVerified) {
      return error(res, 'Email already verified', 400);
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        emailVerificationToken: token,
        emailVerificationExpiresAt: expiresAt,
      },
    });

    logger.info(`Email verification token generated for user: ${user.email}`);

    return success(res, { verificationToken: token, expiresAt }, 'Verification email sent successfully');
  } catch (err) {
    logger.error('Request email verification error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function verifyEmail(req: Request, res: Response) {
  const { token } = req.body;

  if (!token) {
    return error(res, 'Verification token is required', 400);
  }

  try {
    const user = await prisma.user.findFirst({
      where: {
        emailVerificationToken: token,
        emailVerificationExpiresAt: { gt: new Date() },
      },
    });

    if (!user) {
      return error(res, 'Invalid or expired verification token', 400);
    }

    await prisma.user.update({
      where: { id: user.id },
      data: {
        emailVerified: true,
        emailVerificationToken: null,
        emailVerificationExpiresAt: null,
      },
    });

    await createAuditLog(user.id, AuditActions.EMAIL_VERIFIED, 'Email verified successfully', req);

    return success(res, null, 'Email verified successfully');
  } catch (err) {
    logger.error('Verify email error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function requestPasswordReset(req: Request, res: Response) {
  const { email } = req.body;

  if (!email) {
    return error(res, 'Email is required', 400);
  }

  try {
    const user = await prisma.user.findUnique({
      where: { email },
    });

    if (!user) {
      return success(res, null, 'If this email exists, a password reset link has been sent');
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        passwordResetToken: token,
        passwordResetExpiresAt: expiresAt,
      },
    });

    await createAuditLog(user.id, AuditActions.PASSWORD_RESET_REQUEST, 'Password reset requested', req);

    logger.info(`Password reset token generated for user: ${user.email}`);

    return success(res, { resetToken: token, expiresAt }, 'If this email exists, a password reset link has been sent');
  } catch (err) {
    logger.error('Request password reset error:', err);
    return error(res, 'Internal server error', 500);
  }
}

export async function resetPassword(req: Request, res: Response) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const errorMessages = errors
      .array()
      .map((e) => e.msg)
      .join(', ');
    return validationError(res, errorMessages);
  }

  const { token, newPassword } = req.body;

  try {
    const user = await prisma.user.findFirst({
      where: {
        passwordResetToken: token,
        passwordResetExpiresAt: { gt: new Date() },
      },
    });

    if (!user) {
      return error(res, 'Invalid or expired reset token', 400);
    }

    const hashedPassword = await bcrypt.hash(newPassword, config.bcrypt.saltRounds);

    await prisma.$transaction([
      prisma.user.update({
        where: { id: user.id },
        data: {
          password: hashedPassword,
          lastPasswordChange: new Date(),
          passwordResetToken: null,
          passwordResetExpiresAt: null,
        },
      }),
      prisma.refreshToken.updateMany({
        where: { userId: user.id, revoked: false },
        data: { revoked: true },
      }),
    ]);

    await createAuditLog(user.id, AuditActions.PASSWORD_RESET_COMPLETE, 'Password reset successfully', req);

    return success(res, null, 'Password reset successfully');
  } catch (err) {
    logger.error('Reset password error:', err);
    return error(res, 'Internal server error', 500);
  }
}
