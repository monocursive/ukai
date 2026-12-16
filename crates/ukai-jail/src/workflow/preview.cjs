// Expose one Node listener to the supervisor without giving the process TCP bind.
'use strict';
const net = require('node:net');
const port = Number(process.env.UKAI_PREVIEW_PORT);
const path = process.env.UKAI_PREVIEW_SOCKET;
const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
  const requested = args[0]?.port ?? args[0];
  if (Number(requested) !== port) return listen.apply(this, args);
  const server = this;
  const callback = args.at(-1);
  if (typeof callback === 'function') server.once('listening', callback);
  let live = true;
  const spare = new Set();
  Object.defineProperty(server, 'listening', {configurable: true, get: () => live});
  server.address = () => live ? {address: '127.0.0.1', family: 'IPv4', port} : null;
  server.close = cb => {
    if (typeof cb === 'function') server.once('close', cb);
    live = false;
    for (const s of spare) s.destroy();
    process.nextTick(() => server.emit('close'));
    return server;
  };
  function reserve() {
    if (!live) return;
    const socket = net.createConnection({path});
    spare.add(socket);
    function failed(err) {
      if (live) server.emit('error', err);
    }
    socket.once('error', failed);
    socket.once('data', chunk => {
      spare.delete(socket);
      socket.off('error', failed);
      if (!live || chunk[0] !== 1) return socket.destroy();
      socket.pause();
      if (chunk.length > 1) socket.unshift(chunk.subarray(1));
      server.emit('connection', socket);
      socket.resume();
      reserve();
    });
  }
  process.nextTick(() => {
    if (live) server.emit('listening');
    // Dev servers such as Vite create and close probe listeners synchronously.
    // These must never consume browser connections.
    if (live) for (let i=0; i<4; i++) reserve();
  });
  return server;
};
