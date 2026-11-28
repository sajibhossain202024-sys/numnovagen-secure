'use strict';
// Netlify Function entry point. All logic lives in /src; see netlify.toml for the routing rule.
exports.handler = require('../../src/netlify').handler;
