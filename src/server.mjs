import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditIfsBuildfile, toSarifReport } from './analyzers/ifs-auditor.mjs';
import { auditSecpol } from './analyzers/secpol-auditor.mjs';
import { analyzeKernelTrace, analyzeSlog2 } from './analyzers/trace-analyzer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const SAMPLES_DIR = path.join(ROOT_DIR, 'samples');
const TARGET_DIR = path.join(ROOT_DIR, 'target-qnx8');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > 512 * 1024) throw new Error('Payload too large');
    chunks.push(c);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

async function loadSamplesBundle() {
  const [vulnIfs, hardIfs, vulnSecpol, hardSecpol, traceCsv, slog2Log, targetC] = await Promise.all([
    fs.readFile(path.join(SAMPLES_DIR, 'vulnerable-qnx8-automotive.build'), 'utf8'),
    fs.readFile(path.join(SAMPLES_DIR, 'hardened-qnx8-qemu.build'), 'utf8'),
    fs.readFile(path.join(SAMPLES_DIR, 'vulnerable.secpol'), 'utf8'),
    fs.readFile(path.join(SAMPLES_DIR, 'hardened.secpol'), 'utf8'),
    fs.readFile(path.join(SAMPLES_DIR, 'qnx8-priority-inversion-trace.csv'), 'utf8'),
    fs.readFile(path.join(SAMPLES_DIR, 'slog2info-boot.log'), 'utf8'),
    fs.readFile(path.join(TARGET_DIR, 'src', 'qnxlens_agent.c'), 'utf8'),
  ]);
  return { vulnIfs, hardIfs, vulnSecpol, hardSecpol, traceCsv, slog2Log, targetC };
}

export function createQnxLensServer() {
  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const p = urlObj.pathname;

      if (req.method === 'GET' && p === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            status: 'ok',
            service: 'qnxlens-8',
            targetRtos: 'QNX Neutrino 8.0 (x86_64 / aarch64le / QEMU)',
            engines: ['ifs-auditor', 'secpol-auditor', 'trace-analyzer', 'slog2-analyzer', 'codelab'],
          })
        );
        return;
      }

      if (req.method === 'GET' && p === '/api/samples') {
        const samples = await loadSamplesBundle();
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(samples));
        return;
      }

      if (req.method === 'POST' && p === '/api/audit/ifs') {
        const body = await readJsonBody(req);
        const result = auditIfsBuildfile(body.content || '', body.filename || 'qnx8.build');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
        return;
      }

      if (req.method === 'POST' && p === '/api/audit/ifs/sarif') {
        const body = await readJsonBody(req);
        const result = auditIfsBuildfile(body.content || '', body.filename || 'qnx8.build');
        res.writeHead(200, { 'Content-Type': 'application/sarif+json; charset=utf-8' });
        res.end(JSON.stringify(toSarifReport(result), null, 2));
        return;
      }

      if (req.method === 'POST' && p === '/api/audit/secpol') {
        const body = await readJsonBody(req);
        const result = auditSecpol(body.content || '', body.filename || 'policy.secpol');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
        return;
      }

      if (req.method === 'POST' && p === '/api/analyze/trace') {
        const body = await readJsonBody(req);
        const result = analyzeKernelTrace(body.content || '', body.filename || 'trace.csv');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
        return;
      }

      if (req.method === 'POST' && p === '/api/analyze/slog2') {
        const body = await readJsonBody(req);
        const result = analyzeSlog2(body.content || '', body.filename || 'slog2info.log');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
        return;
      }

      if (req.method === 'GET') {
        let rel = p === '/' ? 'index.html' : p === '/codelab' ? 'codelab.html' : p.replace(/^\/+/, '');
        const resolved = path.resolve(PUBLIC_DIR, rel);
        if (!resolved.startsWith(PUBLIC_DIR)) {
          res.writeHead(403);
          res.end('Forbidden');
          return;
        }
        try {
          const data = await fs.readFile(resolved);
          const ext = path.extname(resolved).toLowerCase();
          res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
          res.end(data);
          return;
        } catch {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Not found');
          return;
        }
      }

      res.writeHead(405);
      res.end('Method Not Allowed');
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: err.message || 'Internal Server Error' }));
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const server = createQnxLensServer();
  server.listen(port, '0.0.0.0', () => {
    console.log(`[QNXLens 8.0] Host Studio & Codelab listening on :${port}`);
  });
}
