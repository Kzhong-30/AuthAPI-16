import jwt from 'jsonwebtoken';
import config from '../config';
import prisma from './prisma';

export interface JwtPayload {
  userId: string;
  role: string;
  iat: number;
  exp: number;
}

export function generateAccessToken(payload: { userId: string; role: string }): string {
  const options: jwt.SignOptions = { expiresIn: config.jwt.accessExpiresIn as jwt.SignOptions['expiresIn'] };
  return jwt.sign(payload, config.jwt.secret as jwt.Secret, options);
}

export function generateRefreshToken(payload: { userId: string; role: string }): string {
  const options: jwt.SignOptions = { expiresIn: config.jwt.refreshExpiresIn as jwt.SignOptions['expiresIn'] };
  return jwt.sign(payload, config.jwt.secret as jwt.Secret, options);
}

export function verifyToken(token: string): JwtPayload {
  return jwt.verify(token, config.jwt.secret) as JwtPayload;
}

export function getTokenExpiration(duration: string): Date {
  const now = new Date();
  const match = duration.match(/^(\d+)([smhd])$/);

  if (!match) {
    const defaultMatch = config.jwt.refreshExpiresIn.match(/^(\d+)([smhd])$/);
    if (defaultMatch) {
      const value = parseInt(defaultMatch[1]);
      const unit = defaultMatch[2];
      switch (unit) {
        case 's':
          now.setSeconds(now.getSeconds() + value);
          break;
        case 'm':
          now.setMinutes(now.getMinutes() + value);
          break;
        case 'h':
          now.setHours(now.getHours() + value);
          break;
        case 'd':
          now.setDate(now.getDate() + value);
          break;
      }
      return now;
    }
    now.setDate(now.getDate() + 7);
    return now;
  }

  const value = parseInt(match[1]);
  const unit = match[2];

  switch (unit) {
    case 's':
      now.setSeconds(now.getSeconds() + value);
      break;
    case 'm':
      now.setMinutes(now.getMinutes() + value);
      break;
    case 'h':
      now.setHours(now.getHours() + value);
      break;
    case 'd':
      now.setDate(now.getDate() + value);
      break;
    default:
      now.setDate(now.getDate() + 7);
  }

  return now;
}

export async function isTokenBlacklisted(token: string): Promise<boolean> {
  const blacklisted = await prisma.blacklistedToken.findUnique({
    where: { token },
  });
  return !!blacklisted;
}

export async function addToBlacklist(token: string, userId: string, expiresAt: Date): Promise<void> {
  await prisma.blacklistedToken.create({
    data: {
      token,
      userId,
      expiresAt,
    },
  });
}
