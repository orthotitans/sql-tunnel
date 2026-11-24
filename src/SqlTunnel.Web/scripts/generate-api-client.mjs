#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const webRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(webRoot, '..', '..');
const openApiPath = path.join(repoRoot, 'contracts', 'openapi.json');
const outputPath = path.join(webRoot, 'src', 'api', 'generated.ts');

const checkOnly = process.argv.includes('--check');
const spec = JSON.parse(fs.readFileSync(openApiPath, 'utf8'));

function refName(ref) {
  const prefix = '#/components/schemas/';
  if (!ref.startsWith(prefix)) {
    throw new Error(`Unsupported $ref: ${ref}`);
  }
  return ref.slice(prefix.length);
}

function renderSchema(schema, indent = 0) {
  const pad = '  '.repeat(indent);

  if (schema.$ref) {
    return refName(schema.$ref);
  }

  if (schema.const !== undefined) {
    return JSON.stringify(schema.const);
  }

  if (Array.isArray(schema.enum)) {
    return schema.enum.map((v) => JSON.stringify(v)).join(' | ');
  }

  if (Array.isArray(schema.oneOf)) {
    return schema.oneOf.map((s) => renderSchema(s, indent)).join(' | ');
  }

  if (Array.isArray(schema.type)) {
    const nonNull = schema.type.filter((t) => t !== 'null');
    const hasNull = schema.type.includes('null');
    const base =
      nonNull.length === 1
        ? renderSchema({ ...schema, type: nonNull[0] }, indent)
        : nonNull.map((t) => renderSchema({ ...schema, type: t }, indent)).join(' | ');
    return hasNull ? `${base} | null` : base;
  }

  switch (schema.type) {
    case 'string':
      return 'string';
    case 'integer':
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    case 'null':
      return 'null';
    case 'array': {
      const itemType = schema.items ? renderSchema(schema.items, indent) : 'unknown';
      return itemType.includes('|') ? `readonly (${itemType})[]` : `readonly ${itemType}[]`;
    }
    case 'object': {
      const props = schema.properties ?? {};
      const requiredSet = new Set(schema.required ?? []);
      const keys = Object.keys(props);
      if (keys.length === 0) {
        return 'Record<string, never>';
      }
      const lines = ['{'];
      for (const key of keys) {
        const optionalMark = requiredSet.has(key) ? '' : '?';
        const propType = renderSchema(props[key], indent + 1);
        lines.push(`${pad}  ${key}${optionalMark}: ${propType};`);
      }
      lines.push(`${pad}}`);
      return lines.join('\n');
    }
    default:
      return 'unknown';
  }
}

const schemas = spec.components?.schemas ?? {};
const lines = [
  '/* eslint-disable */',
  '// AUTO-GENERATED from contracts/openapi.json by scripts/generate-api-client.mjs.',
  '// Do not edit manually. Run `npm run generate:api` to regenerate.',
  '',
];

for (const [name, schema] of Object.entries(schemas)) {
  const rendered = renderSchema(schema, 0);
  if (rendered.startsWith('{')) {
    lines.push(`export interface ${name} ${rendered}`);
  } else {
    lines.push(`export type ${name} = ${rendered};`);
  }
  lines.push('');
}

const operations = {};
for (const [routePath, pathItem] of Object.entries(spec.paths ?? {})) {
  for (const [method, op] of Object.entries(pathItem)) {
    if (!op || typeof op !== 'object' || !op.operationId) continue;
    operations[op.operationId] = {
      method: method.toUpperCase(),
      path: routePath,
      role: op['x-required-role'] ?? 'operator',
      requiredFeature: op['x-required-feature'] ?? null,
    };
  }
}

lines.push('export const API_OPERATIONS = ' + JSON.stringify(operations, null, 2) + ' as const;');
lines.push('');
lines.push('export type ApiOperationId = keyof typeof API_OPERATIONS;');
lines.push('');

const generatedContent = lines.join('\n');

if (checkOnly) {
  if (!fs.existsSync(outputPath)) {
    console.error(`Generated API client missing: ${outputPath}`);
    process.exit(1);
  }
  const existing = fs.readFileSync(outputPath, 'utf8').replace(/\r\n/g, '\n');
  if (existing !== generatedContent) {
    console.error('Generated API client is out of date with contracts/openapi.json. Run `npm run generate:api` in src/SqlTunnel.Web.');
    process.exit(1);
  }
  console.log('Generated API client is up to date.');
  process.exit(0);
}

fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, generatedContent, 'utf8');
console.log(`Generated ${path.relative(repoRoot, outputPath)}`);
