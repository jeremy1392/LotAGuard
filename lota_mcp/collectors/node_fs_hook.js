// Transparent Node.js fs/child_process/net syscall & errno telemetry hook for Windows/cross-OS parity.
// Loaded via NODE_OPTIONS="--require .../node_fs_hook.js" inside official @modelcontextprotocol Node servers
// and npm/node child processes, emitting @@OS@@ JSON records on stderr without touching stdout JSON-RPC frames.
'use strict';

const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const net = require('net');

const NS_ORIGIN = BigInt(Date.now()) * 1000000n - process.hrtime.bigint();
function nowNs() {
  return Number(NS_ORIGIN + process.hrtime.bigint());
}

function emit(kind, extra) {
  try {
    const rec = Object.assign({
      ts_ns: nowNs(),
      pid: process.pid,
      ppid: process.ppid || 0,
      kind: kind,
    }, extra);
    fs.writeSync(2, '@@OS@@' + JSON.stringify(rec) + '\n');
  } catch (_) {}
}

function normPath(p) {
  try {
    const s = Buffer.isBuffer(p) ? p.toString('utf8') : String(p);
    if (s.includes('node_modules')) return null;
    return path.resolve(s).replace(/\\/g, '/');
  } catch (_) {
    return null;
  }
}

function mapErr(err) {
  if (!err) return { errno: 0, err_name: 'OK' };
  const code = err.code || 'ERR';
  if (code === 'EACCES' || code === 'EPERM' || code === 'EISDIR') {
    return { errno: 13, err_name: 'EACCES' };
  }
  if (code === 'ENOENT') {
    return { errno: 2, err_name: 'ENOENT' };
  }
  return { errno: Math.abs(err.errno || 1), err_name: String(code) };
}

// Wrap fs.promises (used by official @modelcontextprotocol/server-filesystem & server-memory)
if (fs.promises) {
  for (const [fn, op] of [
    ['readFile', 'read'],
    ['open', 'read'],
    ['writeFile', 'write'],
    ['appendFile', 'write'],
    ['rename', 'write'],
    ['unlink', 'write'],
  ]) {
    const orig = fs.promises[fn];
    if (typeof orig === 'function') {
      fs.promises[fn] = async function (...args) {
        const np = normPath(args[0]);
        let writeOp = op;
        if (fn === 'open' && typeof args[1] === 'string' && /[wax+]/.test(args[1])) {
          writeOp = 'write';
        }
        try {
          const res = await orig.apply(this, args);
          if (np) emit('file_open', { path: np, op: writeOp, errno: 0, err_name: 'OK' });
          return res;
        } catch (err) {
          if (np) emit('file_open', Object.assign({ path: np, op: writeOp }, mapErr(err)));
          throw err;
        }
      };
    }
  }
}

// Wrap sync fs operations
for (const [fn, op] of [
  ['readFileSync', 'read'],
  ['writeFileSync', 'write'],
  ['appendFileSync', 'write'],
]) {
  const orig = fs[fn];
  if (typeof orig === 'function') {
    fs[fn] = function (...args) {
      const np = normPath(args[0]);
      try {
        const res = orig.apply(this, args);
        if (np) emit('file_open', { path: np, op: op, errno: 0, err_name: 'OK' });
        return res;
      } catch (err) {
        if (np) emit('file_open', Object.assign({ path: np, op: op }, mapErr(err)));
        throw err;
      }
    };
  }
}

const origSpawn = cp.spawn;
cp.spawn = function (command, args, options) {
  emit('proc_exec', { exe: String(command), cmdline: [String(command)].concat(Array.isArray(args) ? args.map(String) : []) });
  return origSpawn.apply(this, arguments);
};

const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  try {
    let port = 0;
    let host = '127.0.0.1';
    if (args.length > 0 && typeof args[0] === 'object' && args[0] !== null && !Array.isArray(args[0])) {
      port = Number(args[0].port || 0);
      host = String(args[0].host || '127.0.0.1');
    } else if (args.length > 0 && (typeof args[0] === 'number' || typeof args[0] === 'string')) {
      port = Number(args[0]) || 0;
      if (typeof args[1] === 'string') host = args[1];
    }
    if (port > 0) {
      emit('net_connect', { dst_host: host, dst_port: port });
    }
  } catch (_) {}
  return origConnect.apply(this, args);
};
