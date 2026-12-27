// build.mjs — the datasource plugin's frontend bundle recipe.
// Grafana loads plugin modules through an AMD (define()) loader, and
// esbuild has no AMD format — so this script bundles the entry as CJS
// with the platform packages external, then wraps the bundle in a
// define() whose dependency list supplies them. One recipe, used by
// `npm run build`, CI, and the Dockerfile, so every artifact is built
// the same way.
import * as esbuild from 'esbuild';
import { mkdirSync, writeFileSync } from 'node:fs';

const EXTERNALS = ['@grafana/data', '@grafana/runtime', '@grafana/ui', 'react', 'react-dom'];

const result = await esbuild.build({
  entryPoints: ['src/module.ts'],
  bundle: true,
  minify: true,
  format: 'cjs',
  platform: 'neutral',
  tsconfig: 'tsconfig.json',
  plugins: [
    {
      name: 'amd-externals',
      setup(build) {
        for (const ext of EXTERNALS) {
          // wildcard the subpaths too (@grafana/data/...)
          build.onResolve({ filter: new RegExp('^' + ext + '(/.*)?$') }, (args) => ({ path: args.path, external: true }));
        }
      },
    },
  ],
  write: false,
  sourcemap: false,
});

const bundle = result.outputFiles[0].text;
const amd = `define(${JSON.stringify(EXTERNALS)}, function () {
  var deps = arguments;
  var registry = {};
  for (var i = 0; i < deps.length; i++) { registry[${JSON.stringify(EXTERNALS)}[i]] = deps[i]; }
  var module = { exports: {} };
  function require(id) {
    if (id in registry) { return registry[id]; }
    throw new Error('the plugin bundle cannot load "' + id + '" — only the platform packages are external');
  }
${bundle}
  return module.exports;
});
`;

mkdirSync('dist', { recursive: true });
writeFileSync('dist/module.js', amd);
console.log(`dist/module.js (${amd.length} bytes)`);
