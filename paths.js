'use strict';
const fs = require('node:fs');
const path = require('node:path');

/**
 * Locate the project root (the folder that holds private/, public/ and migrations/).
 * From source, that is the parent of /src. In a bundled Netlify Function __dirname is the bundle's
 * folder, and files listed in netlify.toml `included_files` sit in the function's task root, so several
 * candidates are tried.
 */
function findRoot() {
  const cands = [path.join(__dirname, '..'), __dirname, process.env.LAMBDA_TASK_ROOT, process.cwd(), '/var/task'].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(path.join(c, 'private', 'generator.html')) && fs.existsSync(path.join(c, 'migrations'))) return c;
  }
  throw new Error(`Cannot find the app files (private/, public/, migrations/). Looked in: ${cands.join(', ')}. Check netlify.toml included_files.`);
}

module.exports = { findRoot };
