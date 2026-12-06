import DOMPurify from "dompurify";
import escapeHtml from "escape-html";
import validator from "validator";
import { z } from "zod";

const userSchema = z.object({ name: z.string() });

export function renderHtml(raw: string): string {
  return DOMPurify.sanitize(raw);
}

export function renderEscaped(raw: string): string {
  return escapeHtml(raw);
}

export function validateEmail(raw: string): string {
  return validator.escape(raw);
}

export function parseWithZod(raw: unknown) {
  const parsed = userSchema.safeParse(raw);
  return userSchema.parse(parsed.data);
}

export function parseJsonOnly(raw: string): unknown {
  return JSON.parse(raw);
}
