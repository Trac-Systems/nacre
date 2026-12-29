// Find names a page file uses without declaring or importing them, imports it
// no longer uses and imports the other file does not export. A browser reports the first kind only when that line runs.
//
//   node --expose-internals tools/dashboard/names.mjs
//
// It uses the parser inside Node, so there is nothing to install.

import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { parse } = require('internal/deps/acorn/acorn/dist/acorn');
const root = fileURLToPath(new URL('../../crates/nacre/src/local/dashboard/', import.meta.url));
const files = ['', 'views/'].flatMap(folder => readdirSync(root + folder).filter(name => name.endsWith('.js')).map(name => folder + name));
const GLOBALS = new Set([...Object.getOwnPropertyNames(globalThis), 'undefined', 'arguments',
  'window', 'document', 'location', 'history', 'sessionStorage', 'navigator', 'addEventListener', 'dispatchEvent', 'HashChangeEvent', 'ResizeObserver', 'MutationObserver', 'requestAnimationFrame', 'Node', 'NodeFilter', 'DataTransfer', 'innerWidth', 'innerHeight']);

const problems = [];
const exported = new Map();
const wanted = [];
for (const file of files) {
  const given = new Set();
  exported.set(`/${file}`, given);
  const imported = new Set();
  const declared = new Set();
  const used = new Set();
  const pattern = node => {
    if (!node) return;
    if (node.type === 'Identifier') declared.add(node.name);
    else if (node.type === 'ObjectPattern') node.properties.forEach(item => pattern(item.value ?? item.argument));
    else if (node.type === 'ArrayPattern') node.elements.forEach(pattern);
    else if (node.type === 'AssignmentPattern') pattern(node.left);
    else if (node.type === 'RestElement') pattern(node.argument);
  };
  const visit = (node, parent, key) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) { node.forEach(item => visit(item, parent, key)); return; }
    if (typeof node.type !== 'string') return;
    if (node.type === 'ImportDeclaration') {
      node.specifiers.forEach(item => { imported.add(item.local.name); wanted.push([file, node.source.value, item.imported?.name ?? 'default']); });
      return;
    }
    if (node.type === 'ExportDefaultDeclaration') given.add('default');
    if (node.type === 'ExportNamedDeclaration') (node.declaration.declarations ?? [node.declaration]).forEach(item => given.add(item.id.name));
    if (node.type === 'VariableDeclarator') pattern(node.id);
    if (/Function/.test(node.type)) { pattern(node.id); node.params.forEach(pattern); }
    if (node.type === 'ClassDeclaration') pattern(node.id);
    if (node.type === 'CatchClause') pattern(node.param);
    if (node.type === 'Identifier') {
      const plain = !parent.computed;
      const label = (parent.type === 'MemberExpression' && key === 'property' && plain)
        || (/^(Property|MethodDefinition|PropertyDefinition)$/.test(parent.type) && key === 'key' && plain && !parent.shorthand);
      if (!label) used.add(node.name);
    }
    for (const [name, child] of Object.entries(node)) if (name !== 'type') visit(child, node, name);
  };
  visit(parse(readFileSync(root + file, 'utf8'), { ecmaVersion: 'latest', sourceType: 'module' }), {}, '');
  for (const name of used) if (!declared.has(name) && !imported.has(name) && !GLOBALS.has(name)) problems.push(`${file} uses ${name} without importing it`);
  for (const name of imported) if (!used.has(name)) problems.push(`${file} imports ${name} and does not use it`);
}
for (const [file, from, name] of wanted) if (!exported.get(from)?.has(name)) problems.push(`${file} imports ${name}, which ${from} does not export`);
console.log(problems.length ? problems.join('\n') : `No problems in ${files.length} files.`);
process.exitCode = problems.length ? 1 : 0;
