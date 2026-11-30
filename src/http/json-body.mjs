// Strict JSON body middleware: JSON media type, size limit, and duplicate-key rejection.
import express from 'express';
import { sendApiError } from '../contracts/error-codes.mjs';
import { parseStrictJson } from '../strict-json.mjs';

// Send a fixed API error after running any rejection hook.
async function sendRejection(request, response, code, onError) {
  await onError?.(request, code);
  if (response.headersSent || response.destroyed) return;
  sendApiError(response, code);
}

// Middleware chain that reads raw JSON text up to maxBytes and maps transport/body errors.
export function rawJsonBody(maxBytes, { onError } = {}) {
  return [
    async (request, response, next) => {
      if (!request.is('application/json')) {
        await sendRejection(request, response, 'UNSUPPORTED_MEDIA_TYPE', onError);
        return;
      }
      next();
    },
    express.text({ type: 'application/json', limit: maxBytes }),
    async (error, request, response, next) => {
      let code = null;
      if (error?.status === 413) code = 'PAYLOAD_TOO_LARGE';
      else if (error?.status === 415) code = 'UNSUPPORTED_MEDIA_TYPE';
      else if (error?.status === 400 || error instanceof TypeError) code = 'MALFORMED_INPUT';
      if (code === null) {
        next(error);
        return;
      }
      await sendRejection(request, response, code, onError);
    },
  ];
}

// Middleware chain that leaves the parsed body on request.jsonBody or sends a safe error.
export function strictJsonBody(maxBytes, { onError } = {}) {
  return [
    ...rawJsonBody(maxBytes, { onError }),
    async (request, response, next) => {
      try {
        request.jsonBody = parseStrictJson(typeof request.body === 'string' ? request.body : '', maxBytes);
      } catch (error) {
        const code = error instanceof RangeError && /size limit/.test(error.message) ?
          'PAYLOAD_TOO_LARGE' : 'MALFORMED_INPUT';
        await sendRejection(request, response, code, onError);
        return;
      }
      next();
    },
  ];
}

// True when the value is a plain JSON object with exactly the required keys plus allowed optional ones.
export function hasExactKeys(value, required, optional = []) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  return required.every((key) => Object.hasOwn(value, key)) &&
    keys.every((key) => required.includes(key) || optional.includes(key));
}
