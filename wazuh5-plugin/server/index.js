/* Wazuh 5 STIX/TAXII settings page + feed API proxy. */
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const { URL } = require('url');

const ROUTE_PREFIX = '/api/wazuh_stix_taxii';
const MAX_BODY = 2 * 1024 * 1024;

function backendBase() {
  return (process.env.WAZUH_STIX_TAXII_BACKEND || 'http://host.docker.internal:8787').replace(/\/+$/, '');
}

function readBody(request) {
  return new Promise(function (resolve) {
    const body = request && request.body;
    const raw = request && request.raw && request.raw.req;
    if (Buffer.isBuffer(body)) return resolve(body);
    if (typeof body === 'string') return resolve(Buffer.from(body));
    function readStream(stream) {
      const chunks = [];
      let size = 0;
      let done = false;
      function finish() {
        if (done) return;
        done = true;
        resolve(Buffer.concat(chunks).subarray(0, MAX_BODY));
      }
      stream.on('data', function (chunk) {
        if (size >= MAX_BODY) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        chunks.push(buf);
        size += buf.length;
      });
      stream.on('end', finish);
      stream.on('error', finish);
      stream.on('close', finish);
    }
    if (body && typeof body.on === 'function') return readStream(body);
    if (raw && typeof raw.on === 'function' && raw.readableEnded !== true) return readStream(raw);
    if (body && typeof body === 'object') return resolve(Buffer.from(JSON.stringify(body)));
    resolve(Buffer.alloc(0));
  });
}

function proxy(method, backendPath, body) {
  return new Promise(function (resolve, reject) {
    const target = new URL(backendPath, backendBase());
    const lib = target.protocol === 'https:' ? https : http;
    const headers = { accept: 'application/json' };
    if (body && body.length) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(body.length);
    }
    const req = lib.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: target.pathname + target.search,
      method: method,
      headers: headers,
      rejectUnauthorized: false,
      timeout: 900000,
    }, function (res) {
      const chunks = [];
      res.on('data', function (chunk) { chunks.push(chunk); });
      res.on('end', function () {
        resolve({ status: res.statusCode || 502, body: Buffer.concat(chunks).toString('utf8'), headers: res.headers });
      });
    });
    req.on('timeout', function () { req.destroy(new Error('backend request timed out')); });
    req.on('error', reject);
    if (body && body.length) req.write(body);
    req.end();
  });
}

class StixTaxiiSettingsPlugin {
  constructor(initializerContext) {
    this.logger = initializerContext && initializerContext.logger ? initializerContext.logger.get() : console;
    this.html = null;
  }

  setup(core) {
    const router = core.http.createRouter();
    const plugin = this;

    function settingsHtml() {
      if (plugin.html) return plugin.html;
      try {
        plugin.html = fs.readFileSync(path.join(__dirname, 'settings_app.html'), 'utf8');
      } catch (err) {
        plugin.html = '<!doctype html><html><body><h1>STIX/TAXII settings page unavailable</h1><pre>' + String(err.message) + '</pre></body></html>';
      }
      return plugin.html;
    }

    const publicOptions = { authRequired: true, validate: false };
    router.get({ path: ROUTE_PREFIX + '/settings-app', validate: false, options: publicOptions },
      async function (context, request, response) {
        return response.ok({
          headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store, max-age=0' },
          body: settingsHtml(),
        });
      });

    // POST/PUT need an explicit body schema. Without it OSD hands the
    // handler an empty object and the backend sees no JSON body.
    let bodySchema = null;
    try {
      bodySchema = require('@osd/config-schema').schema.object({}, { unknowns: 'allow' });
    } catch (err) {
      try {
        bodySchema = require('@osd/config-schema').schema.object({});
      } catch (err2) {
        bodySchema = null;
      }
    }
    ['get', 'post', 'put', 'delete'].forEach(function (verb) {
      const method = verb.toUpperCase();
      const validate = (method === 'POST' || method === 'PUT') && bodySchema
        ? { body: bodySchema }
        : false;
      router[verb]({ path: ROUTE_PREFIX + '/{tail*}', validate: validate, options: publicOptions },
        async function (context, request, response) {
          const url = new URL(request.url, 'http://localhost');
          let tail = url.pathname.slice(ROUTE_PREFIX.length);
          if (tail === '/settings-app') {
            return response.ok({ headers: { 'content-type': 'text/html; charset=utf-8' }, body: settingsHtml() });
          }
          const backendPath = '/api/integrations/stix-taxii' + tail + url.search;
          const body = (method === 'GET' || method === 'DELETE' || method === 'HEAD') ? Buffer.alloc(0) : await readBody(request);
          try {
            const result = await proxy(method, backendPath, body);
            return response.custom({
              statusCode: result.status,
              body: result.body,
              headers: {
                'content-type': (result.headers && result.headers['content-type']) || 'application/json',
                'cache-control': 'no-store',
              },
            });
          } catch (err) {
            return response.custom({
              statusCode: 502,
              body: JSON.stringify({ error: 'wazuh_cti backend unavailable: ' + err.message, backend: backendBase() }),
              headers: { 'content-type': 'application/json' },
            });
          }
        });
    });
    this.logger.info('STIX/TAXII settings routes registered under ' + ROUTE_PREFIX);
    return {};
  }

  start() { return {}; }
  stop() {}
}

function plugin(initializerContext) {
  return new StixTaxiiSettingsPlugin(initializerContext);
}

module.exports = { plugin: plugin, StixTaxiiSettingsPlugin: StixTaxiiSettingsPlugin };
