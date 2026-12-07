//! Direct dependencies whose names are one or two edits from a very popular npm package (design 5b).
//!
//! The list is short on purpose: the most downloaded packages, which are the ones typosquatters copy. A name
//! that is itself in the list is never flagged. The finding is a `review`, so a human sees it.

use super::rules::{Class, Finding};
use serde_json::Value;

/// A few hundred of the most depended on npm packages (2026), plus the scoped ones an author would copy.
const POPULAR: &[&str] = &[
    "react",
    "react-dom",
    "lodash",
    "express",
    "axios",
    "chalk",
    "commander",
    "debug",
    "moment",
    "request",
    "async",
    "bluebird",
    "underscore",
    "uuid",
    "yargs",
    "glob",
    "minimist",
    "mkdirp",
    "rimraf",
    "semver",
    "tslib",
    "typescript",
    "webpack",
    "vue",
    "angular",
    "jquery",
    "dotenv",
    "cors",
    "body-parser",
    "morgan",
    "mongoose",
    "mongodb",
    "mysql",
    "mysql2",
    "pg",
    "redis",
    "ioredis",
    "sequelize",
    "knex",
    "prisma",
    "jest",
    "mocha",
    "chai",
    "sinon",
    "eslint",
    "prettier",
    "babel-core",
    "rxjs",
    "ws",
    "socket.io",
    "node-fetch",
    "got",
    "superagent",
    "cheerio",
    "puppeteer",
    "playwright",
    "selenium-webdriver",
    "jsdom",
    "fs-extra",
    "graceful-fs",
    "path-to-regexp",
    "qs",
    "ms",
    "inherits",
    "safe-buffer",
    "readable-stream",
    "through2",
    "split2",
    "pump",
    "concat-stream",
    "iconv-lite",
    "bn.js",
    "buffer",
    "events",
    "process",
    "stream-browserify",
    "util",
    "assert",
    "crypto-js",
    "bcrypt",
    "bcryptjs",
    "jsonwebtoken",
    "passport",
    "helmet",
    "compression",
    "cookie-parser",
    "multer",
    "formidable",
    "busboy",
    "nodemailer",
    "handlebars",
    "ejs",
    "pug",
    "mustache",
    "marked",
    "markdown-it",
    "highlight.js",
    "prismjs",
    "yaml",
    "js-yaml",
    "toml",
    "ini",
    "dotenv-expand",
    "cross-env",
    "nodemon",
    "ts-node",
    "tsx",
    "esbuild",
    "rollup",
    "vite",
    "parcel",
    "gulp",
    "grunt",
    "browserify",
    "terser",
    "uglify-js",
    "postcss",
    "autoprefixer",
    "tailwindcss",
    "sass",
    "less",
    "styled-components",
    "emotion",
    "classnames",
    "clsx",
    "prop-types",
    "redux",
    "react-redux",
    "mobx",
    "zustand",
    "immer",
    "immutable",
    "ramda",
    "date-fns",
    "dayjs",
    "luxon",
    "numeral",
    "validator",
    "joi",
    "yup",
    "zod",
    "ajv",
    "class-validator",
    "reflect-metadata",
    "inversify",
    "rxjs-compat",
    "aws-sdk",
    "firebase",
    "stripe",
    "twilio",
    "openai",
    "anthropic",
    "slack",
    "discord.js",
    "telegraf",
    "node-telegram-bot-api",
    "octokit",
    "simple-git",
    "execa",
    "cross-spawn",
    "shelljs",
    "which",
    "open",
    "ora",
    "inquirer",
    "prompts",
    "enquirer",
    "boxen",
    "figlet",
    "cli-table3",
    "colors",
    "kleur",
    "picocolors",
    "supports-color",
    "ansi-styles",
    "strip-ansi",
    "wrap-ansi",
    "string-width",
    "has-flag",
    "escape-string-regexp",
    "is-number",
    "is-plain-object",
    "is-stream",
    "lru-cache",
    "p-limit",
    "p-queue",
    "p-retry",
    "retry",
    "bottleneck",
    "cacheable-request",
    "http-proxy-agent",
    "https-proxy-agent",
    "proxy-from-env",
    "tough-cookie",
    "form-data",
    "mime",
    "mime-types",
    "mime-db",
    "accepts",
    "content-type",
    "cookie",
    "etag",
    "fresh",
    "depd",
    "destroy",
    "statuses",
    "on-finished",
    "raw-body",
    "send",
    "serve-static",
    "type-is",
    "vary",
    "fastify",
    "koa",
    "hapi",
    "restify",
    "nestjs",
    "next",
    "nuxt",
    "gatsby",
    "remix",
    "svelte",
    "preact",
    "lit",
    "alpinejs",
    "htmx.org",
    "three",
    "d3",
    "chart.js",
    "echarts",
    "leaflet",
    "mapbox-gl",
    "sharp",
    "jimp",
    "canvas",
    "pdfkit",
    "pdf-lib",
    "exceljs",
    "xlsx",
    "papaparse",
    "csv-parse",
    "csv-stringify",
    "archiver",
    "adm-zip",
    "jszip",
    "tar",
    "tar-stream",
    "unzipper",
    "chokidar",
    "fast-glob",
    "globby",
    "minimatch",
    "micromatch",
    "picomatch",
    "anymatch",
    "braces",
    "fill-range",
    "to-regex-range",
    "@types/node",
    "@types/react",
    "@types/express",
    "@types/lodash",
    "@babel/core",
    "@babel/preset-env",
    "@angular/core",
    "@nestjs/core",
    "@aws-sdk/client-s3",
    "@modelcontextprotocol/sdk",
    "@anthropic-ai/sdk",
];

fn squash(name: &str) -> String {
    let lower = name.to_ascii_lowercase().replace("rn", "m");
    lower
        .chars()
        .filter(|character| !matches!(character, '-' | '_' | '.'))
        .map(|character| match character {
            '0' => 'o',
            '1' => 'l',
            '5' => 's',
            other => other,
        })
        .collect()
}

/// Optimal string alignment distance (insert, delete, replace, swap two neighbours).
fn distance(left: &str, right: &str) -> usize {
    let (left, right): (Vec<char>, Vec<char>) = (left.chars().collect(), right.chars().collect());
    let mut grid = vec![vec![0usize; right.len() + 1]; left.len() + 1];
    for (row, line) in grid.iter_mut().enumerate() {
        if let Some(first) = line.first_mut() {
            *first = row;
        }
    }
    for column in 0..=right.len() {
        if let Some(cell) = grid.first_mut().and_then(|line| line.get_mut(column)) {
            *cell = column;
        }
    }
    for row in 1..=left.len() {
        for column in 1..=right.len() {
            let cost = usize::from(left.get(row - 1) != right.get(column - 1));
            let at = |r: usize, c: usize| {
                grid.get(r)
                    .and_then(|line| line.get(c))
                    .copied()
                    .unwrap_or(usize::MAX / 2)
            };
            let mut best = (at(row - 1, column) + 1)
                .min(at(row, column - 1) + 1)
                .min(at(row - 1, column - 1) + cost);
            if row > 1
                && column > 1
                && left.get(row - 1) == right.get(column - 2)
                && left.get(row - 2) == right.get(column - 1)
            {
                best = best.min(at(row - 2, column - 2) + 1);
            }
            if let Some(cell) = grid.get_mut(row).and_then(|line| line.get_mut(column)) {
                *cell = best;
            }
        }
    }
    grid.get(left.len())
        .and_then(|line| line.get(right.len()))
        .copied()
        .unwrap_or(usize::MAX)
}

/// The popular package a name looks like, when it is not that package.
pub fn lookalike(name: &str) -> Option<&'static str> {
    if POPULAR.contains(&name) || name.len() < 4 {
        return None;
    }
    let squashed = squash(name);
    POPULAR.iter().copied().find(|popular| {
        if popular.len() < 4 {
            return false;
        }
        let other = squash(popular);
        if squashed == other {
            return true;
        }
        let allowed = if other.len() >= 8 { 2 } else { 1 };
        distance(&squashed, &other) <= allowed
    })
}

/// `deps.typosquat` for the direct dependencies of `package.json`.
pub fn findings(package_json: &[u8]) -> Vec<Finding> {
    let Ok(value) = serde_json::from_slice::<Value>(package_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "optionalDependencies"] {
        let Some(dependencies) = value.get(section).and_then(Value::as_object) else {
            continue;
        };
        for name in dependencies.keys() {
            if let Some(popular) = lookalike(name) {
                out.push(
                    Finding::new(
                        "deps.typosquat",
                        Class::Review,
                        format!("the dependency `{name}` is a near copy of the popular package `{popular}`"),
                    )
                    .at("package.json", None),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn near_copies_of_popular_names_are_found() {
        for (fake, real) in [
            ("lodahs", "lodash"),
            ("expres", "express"),
            ("reacct", "react"),
            ("axois", "axios"),
            ("c0mmander", "commander"),
            ("cross_env", "cross-env"),
            ("rnoment", "moment"),
        ] {
            assert_eq!(lookalike(fake), Some(real), "{fake}");
        }
    }

    #[test]
    fn real_and_unrelated_names_are_not() {
        for name in [
            "lodash",
            "express",
            "react",
            "left-pad",
            "my-own-http-helper",
            "graphrt-sdk",
            "abc",
            "zod",
        ] {
            assert_eq!(lookalike(name), None, "{name}");
        }
    }

    #[test]
    fn only_direct_dependencies_of_package_json_count() {
        let found = findings(br#"{"dependencies": {"lodahs": "^1.0.0", "express": "^4"}, "devDependencies": {"reacct": "1"}}"#);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found.first().map(|finding| finding.code.as_str()),
            Some("deps.typosquat")
        );
        assert!(findings(b"not json").is_empty());
    }
}
