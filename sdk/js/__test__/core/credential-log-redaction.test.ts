import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SandboxClient } from '../../src/Client.js';
import { fetcherImpl } from '../../src/core/fetcher/Fetcher.js';
import { LogLevel, Logger, type ILogger } from '../../src/core/logging/logger.js';

/**
 * Placeholder values stand in for credentials. They are not secrets.
 * The sandbox API key header is the one the product documents for authentication.
 */
const API_KEY_HEADER = 'X-AIO-API-Key';
const PLACEHOLDER_API_KEY = 'PLACEHOLDER_SANDBOX_API_KEY';
const PLACEHOLDER_BEARER = 'PLACEHOLDER_BEARER_TOKEN';
const PLACEHOLDER_GENERIC_KEY = 'PLACEHOLDER_GENERIC_API_KEY';
const PLACEHOLDER_REQUEST_ID = 'PLACEHOLDER_REQUEST_ID';

type LogEntry = { level: 'debug' | 'info' | 'warn' | 'error'; message: string; args: unknown[] };

function jsonResponse(status = 200): Response {
  return new Response(JSON.stringify({ data: { ok: true } }), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function mockFetch(status = 200) {
  return vi.fn(async (_url: string, _init?: RequestInit) => jsonResponse(status));
}

function containsPlaceholder(value: unknown, placeholder: string): boolean {
  const seen = new Set<object>();
  const walk = (current: unknown): boolean => {
    if (typeof current === 'string') {
      return current.includes(placeholder);
    }
    if (current == null || typeof current !== 'object') {
      return false;
    }
    if (seen.has(current)) {
      return false;
    }
    seen.add(current);
    if (Array.isArray(current)) {
      return current.some(walk);
    }
    return Object.values(current).some(walk);
  };
  return walk(value);
}

function entriesContain(entries: LogEntry[], placeholder: string): boolean {
  return entries.some(
    (entry) => entry.message.includes(placeholder) || entry.args.some((arg) => containsPlaceholder(arg, placeholder)),
  );
}

const noopLogger: ILogger = { debug() {}, info() {}, warn() {}, error() {} };

function captureLogger(): { logger: ILogger; entries: LogEntry[] } {
  const entries: LogEntry[] = [];
  const record =
    (level: LogEntry['level']) =>
    (message: string, ...args: unknown[]) => {
      entries.push({ level, message, args });
    };
  return {
    entries,
    logger: {
      debug: record('debug'),
      info: record('info'),
      warn: record('warn'),
      error: record('error'),
    },
  };
}

function consoleEntries(): LogEntry[] {
  const levels = ['debug', 'info', 'warn', 'error'] as const;
  const entries: LogEntry[] = [];
  for (const level of levels) {
    for (const call of vi.mocked(console[level]).mock.calls) {
      const [message, ...args] = call;
      entries.push({ level, message: String(message), args });
    }
  }
  return entries;
}

function headerValue(init: RequestInit | undefined, name: string): string | null {
  const headers = init?.headers;
  if (headers == null) {
    return null;
  }
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  if (Array.isArray(headers)) {
    const match = headers.find(([key]) => key.toLowerCase() === name.toLowerCase());
    return match == null ? null : String(match[1]);
  }
  const record = headers as Record<string, string>;
  const key = Object.keys(record).find((candidate) => candidate.toLowerCase() === name.toLowerCase());
  return key == null ? null : record[key];
}

describe('sandbox credential logging', () => {
  beforeEach(() => {
    vi.spyOn(console, 'debug').mockImplementation(() => undefined);
    vi.spyOn(console, 'info').mockImplementation(() => undefined);
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Logger.shouldLog minimum level', () => {
    it('treats Info as a minimum and suppresses Debug', () => {
      const logger = new Logger({
        level: LogLevel.Info,
        logger: noopLogger,
        silent: false,
      });
      expect(logger.shouldLog(LogLevel.Debug)).toBe(false);
      expect(logger.shouldLog(LogLevel.Info)).toBe(true);
      expect(logger.shouldLog(LogLevel.Warn)).toBe(true);
      expect(logger.shouldLog(LogLevel.Error)).toBe(true);
    });

    it('treats Error as a minimum and suppresses Debug, Info, and Warn', () => {
      const logger = new Logger({
        level: LogLevel.Error,
        logger: noopLogger,
        silent: false,
      });
      expect(logger.shouldLog(LogLevel.Debug)).toBe(false);
      expect(logger.shouldLog(LogLevel.Info)).toBe(false);
      expect(logger.shouldLog(LogLevel.Warn)).toBe(false);
      expect(logger.shouldLog(LogLevel.Error)).toBe(true);
    });

    it('emits nothing while silent, including errors', () => {
      const logger = new Logger({
        level: LogLevel.Debug,
        logger: noopLogger,
        silent: true,
      });
      expect(logger.shouldLog(LogLevel.Debug)).toBe(false);
      expect(logger.shouldLog(LogLevel.Error)).toBe(false);
    });
  });

  describe('SandboxClient request logs', () => {
    async function callAuthenticatedOperations(client: SandboxClient) {
      await client.shell.execCommand({ command: 'true' });
      await client.file.readFile({ file: '/tmp/placeholder.txt' });
      await client.bash.exec({ command: 'true' });
      await client.code.executeCode({ language: 'python', code: 'print(1)' });
    }

    it('does not write the sandbox API key when logging is enabled at the default Info level', async () => {
      const fetchFn = mockFetch();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
        logging: { silent: false },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await callAuthenticatedOperations(client);

      const entries = consoleEntries();
      expect(fetchFn).toHaveBeenCalled();
      for (const [, init] of fetchFn.mock.calls) {
        expect(headerValue(init, API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      }
      expect(entries.some((entry) => entry.level === 'debug' && entry.message === 'Making HTTP request')).toBe(false);
      expect(entriesContain(entries, PLACEHOLDER_API_KEY)).toBe(false);
    });

    it.each([LogLevel.Info, LogLevel.Warn, LogLevel.Error])(
      'does not emit debug request logs at configured level %s',
      async (level) => {
        const fetchFn = mockFetch();
        const captured = captureLogger();
        const client = new SandboxClient({
          environment: 'http://127.0.0.1:9',
          headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
          logging: { silent: false, level, logger: captured.logger },
          fetch: fetchFn,
          maxRetries: 0,
        });

        await callAuthenticatedOperations(client);

        expect(captured.entries.some((entry) => entry.level === 'debug' && entry.message === 'Making HTTP request')).toBe(
          false,
        );
        expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
        expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      },
    );

    it('redacts the sandbox API key when debug request logging is enabled', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: {
          [API_KEY_HEADER]: PLACEHOLDER_API_KEY,
          'X-Request-Id': PLACEHOLDER_REQUEST_ID,
        },
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await client.shell.execCommand({ command: 'true' });

      const requestLogs = captured.entries.filter((entry) => entry.message === 'Making HTTP request');
      expect(requestLogs).toHaveLength(1);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
      expect(entriesContain(captured.entries, PLACEHOLDER_REQUEST_ID)).toBe(true);
      expect(entriesContain(requestLogs, '[REDACTED]')).toBe(true);
      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
    });

    it('redacts a sandbox API key supplied only on the request', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await client.file.readFile(
        { file: '/tmp/placeholder.txt' },
        { headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY } },
      );

      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
    });

    it('redacts a sandbox API key supplied by a header supplier', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: { [API_KEY_HEADER]: () => PLACEHOLDER_API_KEY },
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await client.bash.exec({ command: 'true' });

      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
    });

    it('logs an HTTP failure at Info without the sandbox API key or a debug request dump', async () => {
      const fetchFn = mockFetch(500);
      const captured = captureLogger();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
        logging: { silent: false, level: LogLevel.Info, logger: captured.logger },
        fetch: fetchFn,
        maxRetries: 0,
      });

      const result = await client.code.executeCode({ language: 'python', code: 'print(1)' });

      expect(result.ok).toBe(false);
      expect(captured.entries.some((entry) => entry.level === 'error')).toBe(true);
      expect(captured.entries.some((entry) => entry.level === 'debug')).toBe(false);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
    });

    it('keeps Authorization and x-api-key redacted in debug request logs', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: {
          Authorization: `Bearer ${PLACEHOLDER_BEARER}`,
          'X-Api-Key': PLACEHOLDER_GENERIC_KEY,
        },
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await client.shell.execCommand({ command: 'true' });

      expect(entriesContain(captured.entries, PLACEHOLDER_BEARER)).toBe(false);
      expect(entriesContain(captured.entries, PLACEHOLDER_GENERIC_KEY)).toBe(false);
      expect(headerValue(fetchFn.mock.calls[0]?.[1], 'authorization')).toContain(PLACEHOLDER_BEARER);
    });

    it('does not log when the client leaves logging at the silent default', async () => {
      const fetchFn = mockFetch();
      const client = new SandboxClient({
        environment: 'http://127.0.0.1:9',
        headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
        fetch: fetchFn,
        maxRetries: 0,
      });

      await client.shell.execCommand({ command: 'true' });

      expect(consoleEntries()).toHaveLength(0);
      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
    });
  });

  describe('fetcherImpl header redaction', () => {
    it('redacts the documented sandbox API key header without lowercasing it first', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();

      await fetcherImpl({
        url: 'http://127.0.0.1:9/v1/shell/exec',
        method: 'POST',
        headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
        body: { command: 'true' },
        requestType: 'json',
        contentType: 'application/json',
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetchFn,
        maxRetries: 0,
      });

      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
      const requestLog = captured.entries.find((entry) => entry.message === 'Making HTTP request');
      expect(requestLog).toBeDefined();
      const headers = (requestLog?.args[0] as { headers?: Record<string, string> } | undefined)?.headers;
      expect(headers?.[API_KEY_HEADER]).toBe('[REDACTED]');
    });

    it('redacts a sandbox API key resolved from a header supplier', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();

      await fetcherImpl({
        url: 'http://127.0.0.1:9/v1/file/read',
        method: 'POST',
        headers: { [API_KEY_HEADER]: async () => PLACEHOLDER_API_KEY },
        body: { file: '/tmp/placeholder.txt' },
        requestType: 'json',
        contentType: 'application/json',
        logging: { silent: false, level: LogLevel.Debug, logger: captured.logger },
        fetchFn,
        maxRetries: 0,
      });

      expect(headerValue(fetchFn.mock.calls[0]?.[1], API_KEY_HEADER)).toBe(PLACEHOLDER_API_KEY);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
    });

    it('does not debug-log request headers at the default Info level', async () => {
      const fetchFn = mockFetch();
      const captured = captureLogger();

      await fetcherImpl({
        url: 'http://127.0.0.1:9/v1/code/execute',
        method: 'POST',
        headers: { [API_KEY_HEADER]: PLACEHOLDER_API_KEY },
        logging: { silent: false, logger: captured.logger },
        fetchFn,
        maxRetries: 0,
      });

      expect(captured.entries.some((entry) => entry.level === 'debug')).toBe(false);
      expect(entriesContain(captured.entries, PLACEHOLDER_API_KEY)).toBe(false);
    });
  });
});
