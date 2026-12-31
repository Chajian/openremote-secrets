import { readFileSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createApp } from '../src/app.mjs';
import { error } from '../src/schemas.mjs';

const paths = {};
const db = new DatabaseSync(':memory:');
const { app } = await createApp({
  config: { origin: 'https://secrets.example.invalid', rpId: 'secrets.example.invalid', keyId: 'document-only' },
  db,
  kms: { keyId: 'document-only' },
  worker: false,
  describe(route) {
    const path = route.path.replace(/:([a-z]+)/g, '{$1}');
    paths[path] ??= {};
    const result = Object.fromEntries(Object.entries(route.response).map(([code, schema]) => [
      code,
      { description: Number(code) === route.status ? 'Success' : 'Sanitized error',
        content: { 'application/json': { schema: schema === error ? { $ref: '#/components/schemas/Error' } : schema } } },
    ]));
    if (route.status === 204) result[204] = { description: 'Success; no response body' };
    const operation = {
      summary: route.description,
      security: route.write ? [{ browserSession: [], csrf: [] }] : route.session ? [{ browserSession: [] }] : [],
      responses: result,
    };
    if (route.params) operation.parameters = Object.entries(route.params.properties).map(([name, schema]) => ({
      name, in: 'path', required: true, schema,
    }));
    if (route.body) operation.requestBody = {
      required: true, content: { 'application/json': { schema: route.body } },
    };
    paths[path][route.method.toLowerCase()] = operation;
  },
});
await app.close();
db.close();

const contract = {
  openapi: '3.1.0',
  info: {
    title: 'OpenRemote Secrets Standalone Browser API', version: '0.1.0',
    description: 'The browser supplies a same-origin HTTPS Origin on writes. The session endpoint creates an anonymous CSRF session before local sign-in. Authenticated routes derive owner from the cookie. Test actions require the isolated fixture harness.',
  },
  servers: [{ url: 'https://secrets.example.invalid' }],
  paths,
  components: {
    securitySchemes: {
      browserSession: { type: 'apiKey', in: 'cookie', name: '__Host-ors' },
      csrf: { type: 'apiKey', in: 'header', name: 'X-CSRF-Token' },
    },
    schemas: { Error: error },
  },
};
const target = new URL('../contracts/openapi.json', import.meta.url);
const encoded = JSON.stringify(contract, null, 2) + '\n';
if (process.argv.includes('--check')) {
  if (readFileSync(target, 'utf8') !== encoded) throw Error('OpenAPI contract is out of date');
} else {
  writeFileSync(target, encoded);
}
