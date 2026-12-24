/** Codes from `error.v1`, so a refusal reads the same in the page and through the broker. */
export type AppErrorCode = 'INVALID_ARGUMENT' | 'MISSING_REQUIRED_ARGUMENT' | 'COUNT_MISMATCH' | 'NOT_BUILT';

export class AppError extends Error {
  constructor(readonly code: AppErrorCode, message: string) {
    super(message);
    this.name = 'AppError';
  }
}

export function invalid(message: string): never {
  throw new AppError('INVALID_ARGUMENT', message);
}
