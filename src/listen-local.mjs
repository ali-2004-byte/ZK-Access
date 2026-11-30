import path from 'node:path';

const LOOPBACK_HOST = '127.0.0.1';

// Return validated absolute ZK_ACCESS_ROOT or undefined when using the repository .local directory.
export function resolveAccessRoot() {
  const rawRoot = process.env.ZK_ACCESS_ROOT;
  if (rawRoot === undefined) return undefined;
  if (!path.isAbsolute(rawRoot)) {
    throw new RangeError('ZK_ACCESS_ROOT must be an absolute path');
  }
  return rawRoot;
}

export function listenLocal(app, { portVariable, defaultPort, serviceName }) {
  const rawPort = process.env[portVariable];
  const port = rawPort === undefined ? defaultPort : Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(`${portVariable} must be a port from 1 to 65535`);
  }

  const server = app.listen(port, LOOPBACK_HOST, () => {
    console.log(`${serviceName} listening at http://${LOOPBACK_HOST}:${port}`);
  });
  return server;
}

// Stop retention timers, wait for in-flight HTTP requests, close idle sockets, and clean up resources.
export function attachGracefulShutdown(server, { stopRetention, onClose }) {
  let closing = false;
  const shutdown = () => {
    if (closing) return;
    closing = true;
    stopRetention?.();
    server.close(async () => {
      try {
        await onClose?.();
      } finally {
        process.exit(0);
      }
    });
    server.closeIdleConnections?.();
    setTimeout(() => server.closeAllConnections?.(), 2000).unref();
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}
