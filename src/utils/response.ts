import { Response } from 'express';

export interface ApiResponse<T = any> {
  code: number;
  data: T | null;
  message: string;
}

export function success<T>(res: Response, data: T, message: string = 'Success'): Response<ApiResponse<T>> {
  return res.status(200).json({
    code: 200,
    data,
    message,
  });
}

export function error(res: Response, message: string = 'Error', code: number = 400): Response<ApiResponse> {
  return res.status(code).json({
    code,
    data: null,
    message,
  });
}

export function validationError(res: Response, errorMessage: string): Response<ApiResponse> {
  return res.status(400).json({
    code: 400,
    data: null,
    message: errorMessage,
  });
}
