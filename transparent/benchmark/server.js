// Local-only browser benchmark. Binding and result file are supplied by our launcher.
// Data is generated/consumed in memory; no test bytes leave this computer/hotspot.
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const [host = '192.168.137.1', portText = '18080', resultPath] = process.argv.slice(2);
const port = Number(portText);
if (net.isIP(host) !== 4 || !Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid bind address');
const page = fs.readFileSync(path.join(__dirname, 'index.html'));
const block = crypto.randomBytes(65536);
const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
  const url = new URL(req.url, `http://${host}:${port}`);
  if (req.method === 'GET' && url.pathname === '/') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.end(page); return;
  }
  if (req.method === 'GET' && url.pathname === '/config') {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({direct:`http://${host}:${port}`,proxy:`http://198.19.255.254:${port}`})); return;
  }
  if (req.method === 'GET' && url.pathname === '/download') {
    const requested = Number(url.searchParams.get('bytes') || 268435456);
    if (!Number.isSafeInteger(requested) || requested < 1 || requested > 268435456) { res.writeHead(400); res.end(); return; }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', requested);
    let remaining = requested;
    const write = () => {
      while (remaining > 0 && !res.destroyed) {
        const size = Math.min(block.length, remaining); remaining -= size;
        if (!res.write(block.subarray(0, size))) { res.once('drain', write); return; }
      }
      if (remaining === 0 && !res.destroyed) res.end();
    };
    write(); return;
  }
  if (req.method === 'POST' && (url.pathname === '/upload' || url.pathname === '/results')) {
    let bytes=0; const parts=[];
    const max=url.pathname==='/upload'?2097152:16384;
    req.on('data',chunk=>{
      bytes+=chunk.length;
      if (bytes > max) { res.writeHead(413); res.end(); req.destroy(); return; }
      if (url.pathname === '/results') parts.push(chunk);
    });
    req.on('end',()=>{
      if (res.destroyed) return;
      if (url.pathname === '/results' && resultPath) {
        try {
          const result=JSON.parse(Buffer.concat(parts).toString('utf8'));
          fs.writeFileSync(resultPath,JSON.stringify({at:new Date().toISOString(),...result},null,2));
        } catch { res.writeHead(400); res.end(); return; }
      }
      res.setHeader('Content-Type','application/json'); res.end(JSON.stringify({bytes}));
    }); return;
  }
  res.writeHead(404); res.end();
});
server.requestTimeout=20000; server.headersTimeout=10000;
server.on('clientError',(_err,socket)=>socket.destroy());
server.listen(port,host,()=>console.log(JSON.stringify({host,port,pid:process.pid,started:new Date().toISOString()})));
