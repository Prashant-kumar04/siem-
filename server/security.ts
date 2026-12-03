import { randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { Request } from "express";

const ACCESS_TOKEN_EXPIRE_SECONDS = 30 * 60;
const SCAN_UPLOADS_PER_MINUTE = 10;
const LOGIN_ATTEMPTS_PER_MINUTE = 10;
const REGISTER_ATTEMPTS_PER_MINUTE = 30;
const SIEM_SYNC_PER_MINUTE = 15;
const EPHEMERAL_RUNTIME_SECRET = randomBytes(32).toString("hex");

function getSecretKey(): string {
  return process.env.SECRET_KEY || EPHEMERAL_RUNTIME_SECRET;
}

export function hashPassword(password: string): string {
  return bcrypt.hashSync(password, 10);
}

export function verifyPassword(plainPassword: string, passwordHash: string): boolean {
  return bcrypt.compareSync(plainPassword, passwordHash);
}

export function createAccessToken(subject: string, extraClaims: Record<string, unknown> = {}): string {
  return jwt.sign({ sub: subject, ...extraClaims }, getSecretKey(), {
    algorithm: "HS256",
    expiresIn: ACCESS_TOKEN_EXPIRE_SECONDS,
  });
}

export function decodeAccessToken(token: string): Record<string, unknown> | null {
  try {
    const decoded = jwt.verify(token, getSecretKey(), { algorithms: ["HS256"] });
    if (typeof decoded === "object" && decoded !== null) {
      return decoded as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

export class ApiError extends Error {
  statusCode: number;
  errorCode: string;
  missing?: string[];

  constructor(statusCode: number, errorCode: string, message: string, missing?: string[]) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.missing = missing;
  }
}

class InMemoryRateLimiter {
  private events = new Map<string, number[]>();
  private checks = 0;

  constructor(
    private limit: number,
    private windowMs = 60_000,
    private message = "Rate limit exceeded. Please wait and try again.",
  ) {}

  check(key: string): void {
    const now = Date.now();
    this.checks += 1;
    if (this.checks % 200 === 0) {
      for (const [k, list] of this.events.entries()) {
        const fresh = list.filter((ts) => now - ts <= this.windowMs);
        if (fresh.length === 0) {
          this.events.delete(k);
        } else {
          this.events.set(k, fresh);
        }
      }
    }
    const recent = (this.events.get(key) || []).filter((ts) => now - ts <= this.windowMs);
    if (recent.length >= this.limit) {
      throw new ApiError(429, "RATE_LIMITED", this.message);
    }
    recent.push(now);
    this.events.set(key, recent);
  }
}

const scanUploadLimiter = new InMemoryRateLimiter(
  SCAN_UPLOADS_PER_MINUTE,
  60_000,
  "Too many scan uploads. Please wait and try again.",
);
const loginLimiter = new InMemoryRateLimiter(
  LOGIN_ATTEMPTS_PER_MINUTE,
  60_000,
  "Too many login attempts. Please wait and try again.",
);
const registerLimiter = new InMemoryRateLimiter(
  REGISTER_ATTEMPTS_PER_MINUTE,
  60_000,
  "Too many registration attempts. Please wait and try again.",
);
const siemSyncLimiter = new InMemoryRateLimiter(
  SIEM_SYNC_PER_MINUTE,
  60_000,
  "Too many SIEM sync requests. Please wait and try again.",
);

function getClientIp(req: Request): string {
  const rawIp = req.ip || req.socket?.remoteAddress || "unknown";
  const isLoopback = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === "::ffff:127.0.0.1";
  if (process.env.TRUSTED_PROXY === "true" || isLoopback) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      return xff.split(",")[0].trim();
    }
  }
  return rawIp;
}

export function enforceScanUploadRateLimit(req: Request): void {
  const ip = getClientIp(req);
  scanUploadLimiter.check(`${ip}:${req.originalUrl || req.path}`);
}

export function enforceLoginRateLimit(req: Request, email: string): void {
  const ip = getClientIp(req);
  loginLimiter.check(`${ip}:${email.toLowerCase()}`);
}

export function enforceRegisterRateLimit(req: Request): void {
  const ip = getClientIp(req);
  registerLimiter.check(ip);
}

export function enforceSiemSyncRateLimit(userId: string): void {
  siemSyncLimiter.check(userId);
}
