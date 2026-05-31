import { body, param, query } from 'express-validator';

const passwordStrengthRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
const passwordStrengthMessage = 'Password must be at least 8 characters long and contain at least one uppercase letter, one lowercase letter, one number, and one special character (@$!%*?&)';

export const registerValidation = [
  body('username').isLength({ min: 3, max: 50 }).withMessage('Username must be 3-50 characters'),
  body('email').isEmail().withMessage('Invalid email format'),
  body('password').custom((value) => {
    if (!passwordStrengthRegex.test(value)) {
      throw new Error(passwordStrengthMessage);
    }
    return true;
  }),
];

export const loginValidation = [body('email').isEmail().withMessage('Invalid email format'), body('password').exists().withMessage('Password is required')];

export const refreshTokenValidation = [body('refreshToken').exists().withMessage('Refresh token is required')];

export const updateRoleValidation = [param('id').isLength({ min: 10, max: 30 }).withMessage('Invalid user ID format'), body('role').isIn(['admin', 'editor', 'viewer']).withMessage('Invalid role')];

export const listUsersValidation = [
  query('page').optional().isInt({ min: 1 }).withMessage('Page must be a positive integer'),
  query('limit').optional().isInt({ min: 1, max: 100 }).withMessage('Limit must be 1-100'),
  query('role').optional().isIn(['admin', 'editor', 'viewer']).withMessage('Invalid role filter'),
  query('keyword').optional().isString().withMessage('Keyword must be a string'),
];

export const resetPasswordValidation = [
  body('token').exists().withMessage('Reset token is required'),
  body('newPassword').custom((value) => {
    if (!passwordStrengthRegex.test(value)) {
      throw new Error(passwordStrengthMessage);
    }
    return true;
  }),
];
